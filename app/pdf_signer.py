"""On-demand PDF signing with pyHanko and the verified native PKCS#11 module."""
import base64
import hashlib
import json
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

import pkcs11
from asn1crypto import x509
from pkcs11 import Attribute, ObjectClass
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.font.api import FontEngineFactory
from pyhanko.pdf_utils.font.opentype import GlyphAccumulator
from pyhanko.pdf_utils.layout import AxisAlignment, SimpleBoxLayoutRule
from pyhanko.pdf_utils.font.basic import SimpleFontEngineFactory
from pyhanko.pdf_utils.text import TextBox, TextBoxStyle
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers, validation
from pyhanko.sign.pkcs11 import PKCS11Signer
from pyhanko.stamp import BaseStamp, TextStampStyle
from pyhanko_certvalidator import ValidationContext


class RequestError(Exception):
    pass


def blank_fields(reader):
    if reader.security_handler is not None:
        raise RequestError("Open an unencrypted PDF to sign it here.")
    return [name for name, _, _ in fields.enumerate_sig_fields(reader, filled_status=False)]


def signature_target(writer, request):
    available = blank_fields(writer.prev)
    existing = request.get("field")
    if existing is not None:
        if available.count(existing) != 1:
            raise RequestError("Select a unique, unsigned signature field.")
        return existing, None
    box = request["box"]
    page = request["page"]
    if type(page) is not int or page < 0 or len(box) != 4 or not all(type(v) is int for v in box):
        raise RequestError("Choose a rectangular signature placement.")
    page_ref, _ = writer.find_page_for_modification(page)
    page_obj = page_ref.get_object()
    while "/MediaBox" not in page_obj:
        page_obj = page_obj["/Parent"]
    media = [float(v) for v in page_obj["/MediaBox"]]
    if not (media[0] <= box[0] < box[2] <= media[2] and media[1] <= box[1] < box[3] <= media[3]):
        raise RequestError("Place the signature inside the page.")
    if "/Perms" in writer.prev.root and "/DocMDP" in writer.prev.root["/Perms"]:
        raise RequestError("Use an existing signature field in this certified PDF.")
    name = "SovereignSignature_" + uuid.uuid4().hex
    return name, fields.SigFieldSpec(name, on_page=page, box=tuple(box))


def verified_module(path):
    path = Path(path)
    digest = "b4e1b8d804ebf444b3c1acc7222a27dfb5d42cea7f6c51d3e067bdcbf2bbef0c"
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 16 * 1024 * 1024:
        raise RequestError("The native driver is unavailable.")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise RequestError("The native driver did not pass verification.")
    result = subprocess.run(
        ["/usr/bin/codesign", "--verify", "--arch", "arm64", "--strict",
         '-R=anchor apple generic and certificate leaf[subject.OU] = "4M7RX53G2N"', str(path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=30,
    )
    if result.returncode:
        raise RequestError("macOS could not verify the driver signature.")
    return pkcs11.lib(str(path))


def describe_document(reader):
    blank_fields(reader)
    signature_fields = list(fields.enumerate_sig_fields(reader))
    if not signature_fields:
        return []
    names_by_widget = {}
    descriptions = []
    for name, value, ref in signature_fields:
        item = {"name": name, "signed": value is not None}
        if value is not None:
            try:
                signature = validation.EmbeddedPdfSignature(reader, ref, name)
                cert = signature.signer_cert
                timestamp = signature.self_reported_timestamp
                item.update({
                    "signer": cert.subject.native.get("common_name") or cert.subject.human_friendly,
                    "issuer": cert.issuer.native.get("common_name") or cert.issuer.human_friendly,
                    "signedAt": timestamp.isoformat() if timestamp else None,
                })
            except Exception:
                # Keep the widget selectable even if this signature cannot be decoded.
                pass
        descriptions.append(item)
        form = ref.get_object()
        if form.get("/Subtype") == "/Widget" or "/Rect" in form:
            names_by_widget[ref.reference] = item
        for kid in form.get("/Kids", []):
            if kid.get_object().get("/Subtype") == "/Widget":
                names_by_widget[kid.reference] = item
    widgets = []
    visible = set()
    for index in range(int(reader.root["/Pages"]["/Count"])):
        page, _ = reader.find_page_for_modification(index)
        for ref in page.get_object().get("/Annots", generic.ArrayObject()).get_object():
            if not isinstance(ref, generic.IndirectObject):
                continue
            item = names_by_widget.get(ref.reference)
            if item is None:
                continue
            annotation = ref.get_object()
            if int(annotation.get("/F", 0)) & (1 | 2 | 32):
                continue
            rect = [float(number) for number in annotation.get("/Rect", [])]
            if len(rect) == 4 and rect[0] != rect[2] and rect[1] != rect[3]:
                widgets.append({**item, "page": index, "rect": rect})
                visible.add(id(item))
    return widgets + [item for item in descriptions if id(item) not in visible]


def certificates(session):
    return session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE})


PIN_ERRORS = (
    pkcs11.exceptions.PinIncorrect,
    pkcs11.exceptions.PinLocked,
    pkcs11.exceptions.PinInvalid,
    pkcs11.exceptions.PinLenRange,
)


def token_serial(token):
    return token.serial.decode("ascii").strip(" \x00")


def selected_token(request):
    module = verified_module(request["module"])
    serial = request["serial"]
    matching = [token for token in module.get_tokens() if token_serial(token) == serial]
    if not serial or len(matching) != 1:
        raise RequestError("Reconnect the selected token and try again.")
    return matching[0]


def read_pin_flags(token):
    try:
        current = token.slot.get_token()
        if token_serial(current) == token_serial(token):
            return int(current.flags)
    except (pkcs11.exceptions.PKCS11Error, AttributeError, ValueError):
        pass
    return None


def pin_failure(error, token=None):
    flags = read_pin_flags(token) if token is not None else None
    if isinstance(error, pkcs11.exceptions.PinLocked):
        flags = (flags or 0) | int(pkcs11.TokenFlag.USER_PIN_LOCKED)
        message = "PIN verification failed."
    elif isinstance(error, pkcs11.exceptions.PinIncorrect):
        message = "The token rejected the PIN. Check it before trying again."
    else:
        message = "The token rejected the PIN format. Check the token’s PIN requirements."
    return {"error": message, "pinFlags": flags, "pinAttemptFailed": True}


class TokenSession:
    def __init__(self):
        self.session = None
        self.serial = None
        self.current_pin = None

    def close(self):
        session, self.session = self.session, None
        self.serial = None
        if self.current_pin is not None:
            self.current_pin[:] = bytes(len(self.current_pin))
            self.current_pin = None
        if session is not None:
            try:
                session.close()
            except pkcs11.exceptions.PKCS11Error:
                pass

    def login(self, request):
        self.close()
        token = selected_token(request)
        try:
            self.session = token.open(user_pin=request.pop("pin"))
        except PIN_ERRORS as error:
            return pin_failure(error, token)
        try:
            data = [base64.b64encode(cert[Attribute.VALUE]).decode("ascii")
                    for cert in certificates(self.session)]
            keys = sum(1 for _ in self.session.get_objects({
                Attribute.CLASS: ObjectClass.PRIVATE_KEY, Attribute.SIGN: True
            }))
        except Exception:
            self.close()
            raise
        self.serial = token_serial(token)
        return {"certificates": data, "signingKeys": keys, "pinFlags": read_pin_flags(token)}

    def verify_current_pin(self, request):
        self.close()
        token = selected_token(request)
        pin = request.pop("pin")
        try:
            self.session = token.open(rw=True, user_pin=pin)
        except PIN_ERRORS as error:
            return pin_failure(error, token)
        except (pkcs11.exceptions.FunctionNotSupported, pkcs11.exceptions.TokenWriteProtected):
            raise RequestError("This token or driver does not allow PIN changes.") from None
        self.serial = token_serial(token)
        self.current_pin = bytearray(pin.encode("utf-8"))
        return {"pinVerified": True, "pinFlags": read_pin_flags(token)}

    def change_pin(self, request):
        if self.session is None or self.current_pin is None or self.serial != request["serial"]:
            raise RequestError("Verify the current PIN before changing it.")
        token = self.session.token
        try:
            if token_serial(token.slot.get_token()) != self.serial:
                raise RequestError("The selected token was disconnected. Start again after reconnecting it.")
            self.session.set_pin(self.current_pin.decode("utf-8"), request.pop("newPIN"))
            return {"pinChanged": True, "pinFlags": read_pin_flags(token)}
        except PIN_ERRORS as error:
            return pin_failure(error, token)
        except (pkcs11.exceptions.FunctionNotSupported, pkcs11.exceptions.TokenWriteProtected):
            raise RequestError("This token or driver does not allow PIN changes.") from None
        finally:
            self.close()

    def sign(self, request):
        if self.session is None or self.current_pin is not None or self.serial != request["serial"]:
            return {"requiresPIN": True}
        matches = []
        for cert in certificates(self.session):
            der = cert[Attribute.VALUE]
            if hashlib.sha256(der).hexdigest() == request["fingerprint"]:
                matches.append((bytes(cert[Attribute.ID]), der))
        if len(matches) != 1 or not matches[0][0]:
            raise RequestError("Reselect the certificate on the connected token.")
        key_id, der = matches[0]
        keys = list(self.session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY, Attribute.ID: key_id}))
        if len(keys) != 1:
            raise RequestError("The selected certificate has no unique signing key on the token.")
        source, output = Path(request["input"]), Path(request["output"])
        if source.resolve() == output.resolve():
            raise RequestError("The signing helper needs a separate staging file.")
        with source.open("rb") as stream:
            writer = IncrementalPdfFileWriter(stream)
            target = signature_target(writer, request)
            signer = PKCS11Signer(self.session, signing_cert=x509.Certificate.load(der), key_id=key_id)
            with output.open("xb") as target_stream:
                write_signature(writer, target_stream, target, signer)
        with output.open("rb") as stream:
            return {"signed": True, "field": target[0], "fields": describe_document(PdfFileReader(stream))}


class SignatureFont(GlyphAccumulator):
    def prepare_write(self):
        if "/W" in self.cidfont_obj:
            return
        super().prepare_write()
        # pyHanko 0.32 copies design-unit widths to /W. PDF text space uses
        # 1,000 units per em, so normalize the widths after font subsetting.
        scale = 1000 / self.units_per_em
        widths = self.cidfont_obj["/W"]
        for index in range(1, len(widths), 2):
            widths[index] = generic.ArrayObject(
                [generic.NumberObject(round(width * scale)) for width in widths[index]]
            )


@dataclass(frozen=True)
class SignatureFontFactory(FontEngineFactory):
    path: Path
    size: int

    def create_font_engine(self, writer, obj_stream=None):
        return SignatureFont(writer=writer, font_handle=self.path.open("rb"),
                             font_size=self.size, obj_stream=obj_stream)


def stamp_font(size, bold=False):
    names = ("Arial Bold", "Arial Unicode", "Arial") if bold else ("Arial Unicode", "Arial")
    for name in names:
        path = Path(f"/System/Library/Fonts/Supplemental/{name}.ttf")
        if path.is_file():
            return SignatureFontFactory(path, size)
    name = "Helvetica-Bold" if bold else "Helvetica"
    return SimpleFontEngineFactory(name, 0.56)


class SignatureStamp(BaseStamp):
    def __init__(self, writer, style, box, text_params):
        super().__init__(writer, style, box)
        self.signer = " ".join((text_params.get("signer") or "").split()) or "Certificate signer"
        self.date, self.time = text_params["ts"].splitlines()

    def text_column(self, name, size, bounds, prefix=(), suffix=(), bold=False, include_signer=True):
        x, y, width, height = bounds
        leading = size + 2
        style = TextBoxStyle(
            font=stamp_font(size, bold=bold and self.signer.isascii()), font_size=size, leading=leading,
            box_layout_rule=SimpleBoxLayoutRule(AxisAlignment.ALIGN_MIN, AxisAlignment.ALIGN_MID),
            text_color=(0.07, 0.12, 0.13),
        )
        box = TextBox(style, writer=self.writer, resources=self.resources, font_name=name)

        def measure(line):
            return box.font_engine.shape(line).x_advance * size

        # Try a few line-break widths and retain the layout with the largest type.
        candidates = []
        words = self.signer.split() if include_signer else []
        for line_count in ((1, 2, 3) if words else (0,)):
            budget = width / min(1, height / (leading * (line_count + len(prefix) + len(suffix))))
            lines = []
            for word in words:
                combined = f"{lines[-1]} {word}" if lines else word
                if lines and measure(combined) <= budget:
                    lines[-1] = combined
                else:
                    lines.append(word)
            all_lines = [*prefix, *lines, *suffix]
            text_width = max(map(measure, all_lines))
            text_height = len(all_lines) * leading
            scale = min(1, width / max(1, round(text_width)), height / text_height)
            candidates.append((scale, all_lines))

        scale, lines = max(candidates, key=lambda candidate: candidate[0])
        box.content = "\n".join(lines)
        commands = box.render()
        bottom = y + (height - box.box.height * scale) / 2
        return b"q %g 0 0 %g %g %g cm %s Q" % (scale, scale, x, bottom, commands)

    @staticmethod
    def key_symbol(x, y, size):
        scale = size / 32
        return (
            b"q %g 0 0 %g %g %g cm 0.866 -0.5 0.5 0.866 8 22 cm "
            b"0.03 0.42 0.28 rg "
            b"7 2.5 m 5.8 5.7 3.2 7.5 0 7.5 c -4.1 7.5 -7.5 4.1 -7.5 0 c "
            b"-7.5 -4.1 -4.1 -7.5 0 -7.5 c 3.6 -7.5 6.5 -5 7.3 -1.5 c "
            b"12.5 -1.5 l 12.5 -4.8 l 15.6 -4.8 l 15.6 -1.5 l "
            b"18 -1.5 l 18 -5.4 l 21.1 -5.4 l 21.1 -1.5 l 22.4 -1.5 l "
            b"24 0.6 l 22.3 2.5 l h "
            b"3.2 0 m 3.2 1.8 1.8 3.2 0 3.2 c -1.8 3.2 -3.2 1.8 -3.2 0 c "
            b"-3.2 -1.8 -1.8 -3.2 0 -3.2 c 1.8 -3.2 3.2 -1.8 3.2 0 c h f* Q"
            % (scale, scale, x, y)
        )

    def signer_column(self, bounds, size, suffix=()):
        x, y, width, height = bounds
        label_height = min(28, height / 4)
        name_height = height - label_height
        return [
            self.text_column(
                "Label", 24, (x, y + name_height, width, label_height),
                prefix=("Digitally Signed By",), include_signer=False,
            ),
            self.text_column(
                "Name", size, (x, y, width, name_height), suffix=suffix, bold=True,
            ),
        ]

    def _render_inner_content(self):
        width, height = self.box.width, self.box.height
        padding = min(5, width / 10, height / 10)
        usable_width, usable_height = width - 2 * padding, height - 2 * padding
        icon_size = min(54, usable_width * 0.13, usable_height * 0.8)
        icon_y = (height - icon_size) / 2
        details = (f"Date: {self.date}", self.time)

        if width < 124 or height < 38:
            text_start = padding + icon_size + 2
            return [
                self.key_symbol(padding, icon_y, icon_size),
                *self.signer_column(
                    (text_start, padding, width - padding - text_start, usable_height),
                    size=26, suffix=details,
                ),
            ]

        gap = icon_size + 10
        left_width = (usable_width - gap) * 0.48
        icon_x = padding + left_width + (gap - icon_size) / 2
        right = padding + left_width + gap
        right_bounds = (right, padding, width - right - padding, usable_height)
        return [
            *self.signer_column((padding, padding, left_width, usable_height), size=46),
            self.key_symbol(icon_x, icon_y, icon_size),
            self.text_column(
                "Details", 26, right_bounds, prefix=details, include_signer=False,
            ),
        ]


class SignatureStampStyle(TextStampStyle):
    def create_stamp(self, writer, box, text_params):
        return SignatureStamp(writer, self, box, text_params)


def write_signature(writer, output, target, signer):
    name, spec = target
    metadata = signers.PdfSignatureMetadata(
        field_name=name, md_algorithm="sha256", subfilter=fields.SigSeedSubFilter.PADES
    )
    stamp = SignatureStampStyle(border_width=0, timestamp_format="%Y.%m.%d\n%H:%M:%S %z")
    signers.PdfSigner(metadata, signer, stamp_style=stamp, new_field_spec=spec).sign_pdf(
        writer, existing_fields_only=spec is None, output=output
    )


def verify_signature(reader, name):
    matches = list(fields.enumerate_sig_fields(reader, filled_status=True, with_name=name))
    if len(matches) != 1:
        raise RequestError("A unique supported digital signature could not be read from this field.")
    _, _, reference = matches[0]
    signature = validation.EmbeddedPdfSignature(reader, reference, name)
    # macOS evaluates the certificate chain against local trust settings. Here,
    # pyHanko checks the PDF byte ranges, CMS signature, and later revisions.
    context = ValidationContext(trust_roots=[], allow_fetching=False)
    status = validation.validate_pdf_signature(signature, signer_validation_context=context)
    cert = signature.signer_cert
    usage = cert.key_usage_value
    return {
        "intact": status.intact,
        "valid": status.valid,
        "coverage": status.coverage.name if status.coverage else None,
        "modification": status.modification_level.name if status.modification_level is not None else None,
        "changesAllowed": status.docmdp_ok,
        "timestampPresent": signature.attached_timestamp_data is not None,
        "certificateUsageAllowsSigning": usage is None or bool(
            usage.native.intersection({"digital_signature", "non_repudiation"})
        ),
        "certificateChain": [
            base64.b64encode(item.dump()).decode("ascii")
            for item in [cert, *signature.other_embedded_certs]
        ],
    }


def respond(data, token):
    try:
        if len(data) > 65536:
            raise RequestError("The signing request is too large.")
        request = json.loads(data)
        if request["action"] == "inspect":
            with open(request["input"], "rb") as stream:
                return {"fields": describe_document(PdfFileReader(stream))}
        if request["action"] == "verify":
            try:
                with open(request["input"], "rb") as stream:
                    return {"verification": verify_signature(PdfFileReader(stream), request["field"])}
            except RequestError:
                raise
            except Exception as error:
                raise RequestError("This PDF signature could not be verified.") from error
        if request["action"] == "login":
            return token.login(request)
        if request["action"] == "verifyPIN":
            return token.verify_current_pin(request)
        if request["action"] == "changePIN":
            return token.change_pin(request)
        if request["action"] == "sign":
            return token.sign(request)
        raise RequestError("Unknown PDF operation.")
    except PIN_ERRORS as error:
        return pin_failure(error)
    except (pkcs11.exceptions.DeviceRemoved, pkcs11.exceptions.DeviceError,
            pkcs11.exceptions.SessionHandleInvalid,
            pkcs11.exceptions.UserNotLoggedIn, pkcs11.exceptions.TokenNotPresent):
        token.close()
        return {"requiresPIN": True}
    except RequestError as error:
        return {"error": str(error)}
    except Exception:
        return {"error": "The operation failed. Check the PDF permissions, token and driver."}


def main():
    token = TokenSession()
    try:
        if sys.argv[1:] == ["--session"]:
            for data in iter(lambda: sys.stdin.buffer.readline(65538), b""):
                print(json.dumps(respond(data, token)), flush=True)
                if len(data) > 65536:
                    break
                del data
        else:
            print(json.dumps(respond(sys.stdin.buffer.read(65537), token)))
    finally:
        token.close()


if __name__ == "__main__":
    main()
