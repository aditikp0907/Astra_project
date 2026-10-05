import os
from pathlib import Path

import pytesseract
from pdf2image import convert_from_path
from pypdf import PdfReader


TESSERACT_CMD = os.getenv("TESSERACT_CMD", r"D:\OneDrive\tesseract.exe")

pytesseract.pytesseract.tesseract_cmd = TESSERACT_CMD


def extract_pdf_text(file_path: str) -> str:
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"PDF not found: {path}")

    if path.suffix.lower() != ".pdf":
        raise ValueError("Input file must be a PDF.")

    reader = PdfReader(str(path))

    pages = []
    for page in reader.pages:
        pages.append(page.extract_text() or "")

    text = "\n\n".join(pages).strip()

    # Normal PDF: use embedded text.
    if len(text) >= 100:
        return text

    # Scanned PDF: fall back to OCR.
    images = convert_from_path(str(path), dpi=200)

    ocr_pages = []
    for image in images:
        ocr_text = pytesseract.image_to_string(image, lang="eng")
        ocr_pages.append(ocr_text)

    return "\n\n".join(ocr_pages).strip()
