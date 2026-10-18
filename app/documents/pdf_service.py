"""
PDF text extraction with page-level OCR fallback.

Each page is read for embedded text first. A page with (almost) no
embedded text is a scanned or image-only page, so it is rendered and
OCR'd on its own. Mixed reports (typed pages plus scanned annexes or
screenshots of findings) therefore keep all their content, which a
whole-document fallback would lose.

OCR engines, in order of preference:

1. RapidOCR with its English model (pip install rapidocr), falling back to
   the bundled multilingual model (rapidocr_onnxruntime): pure Python, no system
   binaries, accurate on report-style text.
2. Tesseract, when its binary is installed (TESSERACT_CMD or PATH).

Pages are rendered with pypdfium2, so Poppler is not required.
"""

import contextvars
import importlib.util
import logging
import os
import re
import shutil
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Any

from pypdf import PdfReader

from app.diagnostics import step


log = logging.getLogger("astra.pdf")

# A page with fewer embedded characters than this is treated as scanned.
MIN_PAGE_TEXT = 40
# Rendering resolution for OCR; 200 dpi balances accuracy and speed.
OCR_DPI = 200
# Scanned pages OCR'd per upload (ASTRA_MAX_OCR_PAGES). A dense scanned
# page takes a few seconds; pages are OCR'd in parallel (OCR_WORKERS).
MAX_OCR_PAGES = int(os.getenv("ASTRA_MAX_OCR_PAGES", "300") or 300)
# Pages OCR'd at once, each with an equal share of the CPU threads.
OCR_WORKERS = max(1, min(4, (os.cpu_count() or 2) // 2))
# RapidOCR lines below this recognition confidence are discarded.
MIN_OCR_CONFIDENCE = 0.5

_TESSERACT_CANDIDATES = (
    r"C:\Program Files\Tesseract-OCR\tesseract.exe",
    r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    "/usr/bin/tesseract",
    "/usr/local/bin/tesseract",
    "/opt/homebrew/bin/tesseract",
)


class OCRUnavailableError(RuntimeError):
    """The PDF needs OCR but no OCR engine is installed."""


# ============================================================
# Public API
# ============================================================

def extract_pdf_text(file_path: str) -> str:
    """The text of a PDF (embedded text, OCR for scanned pages)."""
    return extract_pdf_document(file_path)["text"]


def extract_pdf_document(file_path: str) -> dict[str, Any]:
    """
    Extract a PDF's text page by page.

    Returns {"text", "page_count", "ocr_pages", "ocr_engine", "warnings"}.
    Raises FileNotFoundError / ValueError for bad input and
    OCRUnavailableError when a fully scanned PDF cannot be OCR'd.
    """
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"PDF not found: {path}")

    if path.suffix.lower() != ".pdf":
        raise ValueError("Input file must be a PDF.")

    reader = PdfReader(str(path))

    if reader.is_encrypted:
        # Many reports are "encrypted" only to block editing, with an
        # empty user password. A real password cannot be guessed.
        if not reader.decrypt(""):
            raise ValueError("The PDF is password-protected.")

    warnings: list[str] = []
    page_texts: list[str] = []
    scanned: list[int] = []

    for index, page in enumerate(reader.pages):
        try:
            text = page.extract_text() or ""
        except Exception:  # damaged content stream on one page
            log.warning("text extraction failed on page %s", index + 1)
            text = ""

        text = clean_text(text)
        page_texts.append(text)

        if len(re.sub(r"\s", "", text)) < MIN_PAGE_TEXT:
            scanned.append(index)

    ocr_pages: list[int] = []
    engine_name = None

    if scanned:
        with step("Load OCR engine"):
            engine = _ocr_engine() if ocr_enabled() else None

        if engine is None:
            if len(scanned) == len(page_texts):
                raise OCRUnavailableError(
                    "This PDF is scanned (image-only), and OCR is not "
                    "available on this server. Upload a PDF with selectable "
                    "text, or run ASTRA where OCR is enabled."
                )
            warnings.append(
                f"{len(scanned)} page(s) contain no text layer and were "
                "skipped because OCR is not available on this server."
            )
        else:
            engine_name, run_ocr = engine
            to_ocr = scanned[:MAX_OCR_PAGES]

            if len(scanned) > MAX_OCR_PAGES:
                warnings.append(
                    f"Only the first {MAX_OCR_PAGES} of {len(scanned)} "
                    "scanned pages were OCR'd."
                )

            for index, text in _ocr_pages(path, to_ocr, run_ocr):
                if text is None:
                    warnings.append(f"OCR failed on page {index + 1}.")
                    continue

                # Keep whatever embedded text the page had (e.g. a caption)
                # in front of the OCR'd image text.
                page_texts[index] = "\n".join(
                    part for part in (page_texts[index], text) if part
                )
                ocr_pages.append(index + 1)

    text = "\n\n".join(page for page in page_texts if page).strip()

    return {
        "text": text,
        "page_count": len(page_texts),
        "ocr_pages": ocr_pages,
        "ocr_engine": engine_name,
        "warnings": warnings,
    }


def clean_text(text: str) -> str:
    """Normalise extracted text without changing identifiers."""
    # NFKC turns ligatures (ﬁ), full-width digits and non-breaking spaces
    # into plain characters so "CVE‑2021‑44228" with odd dashes matches.
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\u2010-\u2015\u2212]", "-", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t\f\v]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def ocr_enabled() -> bool:
    """ASTRA_OCR=off skips OCR, e.g. on a free server with 512 MB of memory."""
    return os.getenv("ASTRA_OCR", "on").strip().lower() not in {"off", "0", "false", "no"}


def ocr_status() -> dict[str, Any]:
    """
    Which OCR engine scanned reports will use, for the health page.

    Checks what is installed without loading any model: the models take
    hundreds of MB and are loaded only when a scanned page needs them.
    """
    if not ocr_enabled():
        return {"available": False, "engine": None, "disabled": True}
    if _ocr_engine.cache_info().currsize:  # already loaded
        engine = _ocr_engine()
        return {"available": engine is not None, "engine": engine[0] if engine else None}

    if importlib.util.find_spec("rapidocr") is not None:
        engine = "RapidOCR (English)"
    elif importlib.util.find_spec("rapidocr_onnxruntime") is not None:
        engine = "RapidOCR"
    elif _find_tesseract():
        engine = "Tesseract"
    else:
        engine = None
    return {"available": engine is not None, "engine": engine}


# ============================================================
# Rendering and OCR engines
# ============================================================

def _ocr_pages(path: Path, indexes: list[int], run_ocr):
    """
    (index, text or None) for each page, in page order. OCR_WORKERS pages
    are recognised at once; rendering stays in this thread (pdfium is not
    thread-safe) and only a few rendered pages are held in memory.
    """

    def recognise(index: int, image):
        try:
            with step(f"OCR page {index + 1}"):
                return index, clean_text(run_ocr(image))
        except Exception:
            log.exception("OCR failed on page %s", index + 1)
            return index, None

    if OCR_WORKERS == 1:
        for index, image in _render_pages(path, indexes):
            yield recognise(index, image)
        return

    with ThreadPoolExecutor(max_workers=OCR_WORKERS) as pool:
        pending = []
        for index, image in _render_pages(path, indexes):
            # Each task carries the upload's context, so debug timings
            # record its OCR step.
            context = contextvars.copy_context()
            pending.append(pool.submit(context.run, recognise, index, image))
            if len(pending) >= OCR_WORKERS * 2:
                yield pending.pop(0).result()
        for future in pending:
            yield future.result()


def _render_pages(path: Path, indexes: list[int]):
    import pypdfium2 as pdfium

    document = pdfium.PdfDocument(str(path))
    try:
        for index in indexes:
            page = document[index]
            try:
                bitmap = page.render(scale=_native_dpi(page, pdfium) / 72)
                yield index, bitmap.to_pil().convert("RGB")
            finally:
                page.close()
    finally:
        document.close()


def _native_dpi(page, pdfium) -> float:
    """
    The resolution of a scanned page's image, so it is OCR'd at its own
    pixel size: resampling a 150 dpi scan to 200 dpi blurs strokes and
    makes the text detector miss lines. Clamped to a sensible range.
    """
    try:
        width_points = page.get_width()
        largest = 0.0
        for obj in page.get_objects(filter=[pdfium.raw.FPDF_PAGEOBJ_IMAGE]):
            pixel_width, _pixel_height = obj.get_px_size()
            left, _bottom, right, _top = obj.get_bounds()
            if right - left > width_points * 0.5 and pixel_width:
                largest = max(largest, pixel_width / ((right - left) / 72))
        if largest:
            return min(max(largest, 150.0), 300.0)
    except Exception as error:  # unusual page structure: use the default
        log.debug("native resolution unavailable: %s", error)
    return OCR_DPI


@lru_cache(maxsize=1)
def _ocr_engine():
    """(name, image -> text) for the best installed engine, or None."""
    try:
        import numpy as np
        from rapidocr import LangRec, ModelType, OCRVersion, RapidOCR

        # The English PP-OCRv5 recogniser keeps word spaces, which the
        # multilingual default merges ("4.1SQLInjection"), and headings
        # are what separates one finding from the next. Its model is
        # downloaded once on first use.
        ocr = RapidOCR(
            params={
                "Rec.lang_type": LangRec.EN,
                "Rec.ocr_version": OCRVersion.PPOCRV5,
                "Rec.model_type": ModelType.MOBILE,
                # Slightly lower detection thresholds: a missed line can be
                # a missed "Severity:" field.
                "Det.box_thresh": 0.4,
                "Det.thresh": 0.2,
                # Detection on a page scaled to 960 px is four times faster
                # and finds the same lines on report pages.
                "Det.limit_side_len": 960,
                "Det.limit_type": "max",
                # Report pages are upright. The angle classifier flipped
                # some lines and lost text (81% vs 100% match on a test
                # report), and costs time.
                "Global.use_cls": False,
                # Pages are OCR'd in parallel: share the cores between them.
                "EngineConfig.onnxruntime.intra_op_num_threads": max(
                    1, (os.cpu_count() or 2) // OCR_WORKERS
                ),
                "Global.log_level": "error",
            }
        )
        ocr(np.full((64, 64, 3), 255, dtype=np.uint8))  # load models now

        def run_rapidocr_en(image) -> str:
            output = ocr(np.array(image))
            boxes = getattr(output, "boxes", None)
            if boxes is None:
                return ""
            return _lines_from_boxes(
                [
                    [box.tolist(), text, score]
                    for box, text, score in zip(boxes, output.txts, output.scores)
                ]
            )

        return "RapidOCR (English)", run_rapidocr_en

    except Exception as error:  # not installed, or model download failed
        log.info("RapidOCR English model unavailable: %s", error)

    try:
        import numpy as np
        from rapidocr_onnxruntime import RapidOCR as BundledRapidOCR

        bundled = BundledRapidOCR()

        def run_rapidocr(image) -> str:
            result, _elapsed = bundled(np.array(image))
            return _lines_from_boxes(result or [])

        return "RapidOCR", run_rapidocr

    except Exception as error:  # not installed, or model files missing
        log.info("RapidOCR unavailable: %s", error)

    tesseract = _find_tesseract()
    if tesseract:
        import pytesseract

        pytesseract.pytesseract.tesseract_cmd = tesseract

        def run_tesseract(image) -> str:
            return pytesseract.image_to_string(image, lang="eng")

        return "Tesseract", run_tesseract

    return None


def _find_tesseract() -> str | None:
    configured = os.getenv("TESSERACT_CMD")
    if configured and Path(configured).exists():
        return configured

    found = shutil.which("tesseract")
    if found:
        return found

    for candidate in _TESSERACT_CANDIDATES:
        if Path(candidate).exists():
            return candidate

    return None


def _lines_from_boxes(result: list) -> str:
    """
    Rebuild reading order from RapidOCR boxes.

    Each item is [box, text, confidence], box = four (x, y) corners.
    Boxes whose vertical centres are close form one line, read left to
    right, so table rows stay on one line ("CVE-… Critical 9.8 10.0.0.5").
    """
    items = []

    for box, text, confidence in result:
        try:
            if float(confidence) < MIN_OCR_CONFIDENCE or not str(text).strip():
                continue
            ys = [point[1] for point in box]
            xs = [point[0] for point in box]
            items.append(
                (
                    (min(ys) + max(ys)) / 2,
                    min(xs),
                    max(ys) - min(ys),
                    str(text).strip(),
                )
            )
        except (TypeError, ValueError, IndexError):
            continue

    items.sort(key=lambda item: (item[0], item[1]))

    lines: list[list[tuple[float, str]]] = []
    centre = None

    for y, x, height, text in items:
        if centre is not None and abs(y - centre) <= max(height, 8) * 0.6:
            lines[-1].append((x, text))
        else:
            lines.append([(x, text)])
            centre = y

    return "\n".join(
        "  ".join(text for _x, text in sorted(line)) for line in lines
    )
