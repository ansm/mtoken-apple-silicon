"""On-demand PDF signing with pyHanko and the verified native PKCS#11 module."""
import hashlib
import json
import subprocess
import sys
import uuid
from pathlib import Path

import pkcs11
from asn1crypto import x509
from pkcs11 import Attribute, ObjectClass
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers
from pyhanko.sign.pkcs11 import PKCS11Signer
from pyhanko.stamp import TextStampStyle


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


def selected_token(module, serial, fingerprint):
    matches = []
    for token in module.get_tokens():
        if token.serial.decode("ascii").strip(" \x00") != serial:
            continue
        with token.open() as session:
            for cert in session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE}):
                der = cert[Attribute.VALUE]
                if hashlib.sha256(der).hexdigest() == fingerprint:
                    matches.append((token, bytes(cert[Attribute.ID]), der))
    if len(matches) != 1 or not matches[0][1]:
        raise RequestError("Reconnect the selected token and select its certificate again.")
    return matches[0]


def write_signature(writer, output, target, signer):
    name, spec = target
    metadata = signers.PdfSignatureMetadata(
        field_name=name, md_algorithm="sha256", subfilter=fields.SigSeedSubFilter.PADES
    )
    stamp = TextStampStyle(border_width=1, stamp_text="Digitally signed by %(signer)s\nSigned at %(ts)s")
    signers.PdfSigner(metadata, signer, stamp_style=stamp, new_field_spec=spec).sign_pdf(
        writer, existing_fields_only=spec is None, output=output
    )


def sign(request):
    source = Path(request["input"])
    output = Path(request["output"])
    if source.resolve() == output.resolve():
        raise RequestError("Save the signed PDF as a new copy.")
    with source.open("rb") as stream:
        writer = IncrementalPdfFileWriter(stream)
        target = signature_target(writer, request)
        token, key_id, der = selected_token(
            verified_module(request["module"]), request["serial"], request["fingerprint"]
        )
        try:
            with token.open(user_pin=request["pin"]) as session:
                keys = list(session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY, Attribute.ID: key_id}))
                if len(keys) != 1:
                    raise RequestError("The selected certificate has no unique signing key on the token.")
                signer = PKCS11Signer(session, signing_cert=x509.Certificate.load(der), key_id=key_id)
                with output.open("xb") as target_stream:
                    write_signature(writer, target_stream, target, signer)
        except (pkcs11.exceptions.PinIncorrect, pkcs11.exceptions.PinLocked) as error:
            raise RequestError("The token rejected the PIN or is locked. Check the token before retrying.") from error


def main():
    try:
        data = sys.stdin.buffer.read(65537)
        if len(data) > 65536:
            raise RequestError("The signing request is too large.")
        request = json.loads(data)
        if request["action"] == "inspect":
            with open(request["input"], "rb") as stream:
                print(json.dumps({"fields": blank_fields(PdfFileReader(stream))}))
        elif request["action"] == "sign":
            sign(request)
            print(json.dumps({"signed": True}))
        else:
            raise RequestError("Unknown PDF operation.")
    except RequestError as error:
        print(json.dumps({"error": str(error)}))
    except Exception:
        print(json.dumps({"error": "The operation failed. Check the PDF permissions, token and driver."}))


if __name__ == "__main__":
    main()
