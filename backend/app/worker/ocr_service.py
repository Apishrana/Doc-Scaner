import io
import os
import re
import shutil
from typing import Any

from PIL import Image
import pytesseract
from pytesseract import TesseractError, TesseractNotFoundError

from app.worker.documentTypes import TextSpan
from app.worker.errors import PermanentWorkerError


class OcrService:
    """Local Tesseract OCR adapter; no remote OCR calls are made."""

    def __init__(self, language: str = "eng"):
        executable = os.getenv("TESSERACT_CMD") or shutil.which("tesseract")
        self.executable = executable
        self.language = language

    def recognizeImage(self, image: Image.Image) -> list[TextSpan]:
        if not self.executable:
            raise PermanentWorkerError(
                "Tesseract executable is not installed or on PATH", "ocr.configure"
            )
        pytesseract.pytesseract.tesseract_cmd = self.executable
        sourceWidth, sourceHeight = image.size
        rotation = 0
        try:
            orientation = pytesseract.image_to_osd(image, config="--psm 0")
            rotationMatch = re.search(r"^Rotate:\s*(0|90|180|270)\s*$", orientation, re.MULTILINE)
            if rotationMatch:
                rotation = int(rotationMatch.group(1))
        except TesseractError:
            # OSD data is optional on some installations; continue with the original image.
            pass

        ocrImage = image.rotate(-rotation, expand=True) if rotation else image
        try:
            output: dict[str, Any] = pytesseract.image_to_data(
                ocrImage.convert("RGB"),
                lang=self.language,
                config="--psm 6",
                output_type=pytesseract.Output.DICT,
            )
        except TesseractNotFoundError as error:
            raise PermanentWorkerError("Tesseract executable is unavailable", "ocr") from error
        except TesseractError as error:
            raise PermanentWorkerError("Tesseract could not read the document", "ocr") from error

        spans: list[TextSpan] = []
        for index, rawText in enumerate(output.get("text", [])):
            text = str(rawText).strip()
            if not text:
                continue
            try:
                confidence = float(output["conf"][index]) / 100.0
            except (KeyError, TypeError, ValueError):
                confidence = 0.0
            if confidence < 0.15:
                continue
            left = float(output["left"][index])
            top = float(output["top"][index])
            right = left + float(output["width"][index])
            bottom = top + float(output["height"][index])
            if rotation == 90:
                left, top, right, bottom = (
                    top,
                    sourceHeight - right,
                    bottom,
                    sourceHeight - left,
                )
            elif rotation == 180:
                left, top, right, bottom = (
                    sourceWidth - right,
                    sourceHeight - bottom,
                    sourceWidth - left,
                    sourceHeight - top,
                )
            elif rotation == 270:
                left, top, right, bottom = (
                    sourceWidth - bottom,
                    left,
                    sourceWidth - top,
                    right,
                )
            spans.append(TextSpan(text, (left, top, right, bottom), confidence))
        return spans

    def recognizePdfPage(
        self, page: Any, dpi: int
    ) -> tuple[list[TextSpan], float, float]:
        try:
            pixmap = page.get_pixmap(dpi=dpi, alpha=False)
            with Image.open(io.BytesIO(pixmap.tobytes("png"))) as renderedImage:
                image = renderedImage.copy()
            try:
                pixelSpans = self.recognizeImage(image)
            finally:
                image.close()
        except PermanentWorkerError:
            raise
        except Exception as error:
            raise PermanentWorkerError("PDF page could not be rendered for OCR", "ocr") from error

        pageRect = page.rect
        scaleX = float(pageRect.width) / max(float(image.width), 1.0)
        scaleY = float(pageRect.height) / max(float(image.height), 1.0)
        pageSpans = [
            TextSpan(
                span.text,
                (
                    span.bbox[0] * scaleX,
                    span.bbox[1] * scaleY,
                    span.bbox[2] * scaleX,
                    span.bbox[3] * scaleY,
                ),
                span.confidence,
            )
            for span in pixelSpans
        ]
        return pageSpans, float(pageRect.width), float(pageRect.height)
