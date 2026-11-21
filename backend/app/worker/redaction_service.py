from pathlib import Path

import pymupdf
from PIL import Image, ImageDraw, ImageFont, ImageOps, UnidentifiedImageError

from models.scans import DetectionAction, Detections, RedactionMode

from app.worker.errors import PermanentWorkerError


class RedactionService:
    """Creates a separate sanitized PDF or image; never modifies the source."""

    def redact(
        self,
        originalPath: Path,
        outputPath: Path,
        mimeType: str,
        redactionMode: RedactionMode,
        detections: list[Detections],
    ) -> int:
        redactions = [
            item for item in detections
            if item.action == DetectionAction.Redact and item.bbox is not None
        ]
        if mimeType == "application/pdf":
            self._redactPdf(originalPath, outputPath, redactionMode, redactions)
        elif mimeType in {"image/png", "image/jpeg"}:
            self._redactImage(originalPath, outputPath, mimeType, redactionMode, redactions)
        else:
            raise PermanentWorkerError("Unsupported file type for redaction", "redact.validate")
        if not outputPath.is_file() or outputPath.stat().st_size == 0:
            raise PermanentWorkerError("Sanitized output was not created", "redact.save")
        return len(redactions)

    def _redactPdf(
        self,
        originalPath: Path,
        outputPath: Path,
        redactionMode: RedactionMode,
        detections: list[Detections],
    ) -> None:
        try:
            pdfDocument = pymupdf.open(originalPath)
        except Exception as error:
            raise PermanentWorkerError("PDF could not be opened for redaction", "redact.open") from error
        fillColor = self._fillColor(redactionMode)
        try:
            for detection in detections:
                pageNo = detection.page_no or 0
                if pageNo < 1 or pageNo > len(pdfDocument):
                    continue
                bbox = detection.bbox or {}
                try:
                    rect = pymupdf.Rect(
                        float(bbox["x0"]), float(bbox["y0"]),
                        float(bbox["x1"]), float(bbox["y1"]),
                    )
                except (KeyError, TypeError, ValueError):
                    continue
                page = pdfDocument[pageNo - 1]
                rect &= page.rect
                if rect.is_empty or rect.is_infinite:
                    continue
                replacement = detection.masked_value if redactionMode == RedactionMode.Mask else None
                page.add_redact_annot(
                    rect,
                    text=replacement,
                    fontname="helv" if replacement else None,
                    fontsize=8 if replacement else 11,
                    fill=fillColor,
                    text_color=(0, 0, 0),
                    cross_out=False,
                )
            for page in pdfDocument:
                page.apply_redactions(images=pymupdf.PDF_REDACT_IMAGE_PIXELS)
            pdfDocument.save(outputPath, garbage=4, deflate=True, clean=True)
        except PermanentWorkerError:
            raise
        except Exception as error:
            raise PermanentWorkerError("PDF redaction failed", "redact.pdf") from error
        finally:
            pdfDocument.close()

    def _redactImage(
        self,
        originalPath: Path,
        outputPath: Path,
        mimeType: str,
        redactionMode: RedactionMode,
        detections: list[Detections],
    ) -> None:
        try:
            with Image.open(originalPath) as source:
                image = ImageOps.exif_transpose(source).convert("RGB")
                drawing = ImageDraw.Draw(image)
                fillColor = (0, 0, 0) if redactionMode == RedactionMode.Blackout else (255, 255, 255)
                for detection in detections:
                    bbox = detection.bbox or {}
                    try:
                        x0 = max(0, min(image.width, int(bbox["x0"])))
                        y0 = max(0, min(image.height, int(bbox["y0"])))
                        x1 = max(0, min(image.width, int(bbox["x1"])))
                        y1 = max(0, min(image.height, int(bbox["y1"])))
                    except (KeyError, TypeError, ValueError):
                        continue
                    if x1 <= x0 or y1 <= y0:
                        continue
                    drawing.rectangle((x0, y0, x1, y1), fill=fillColor)
                    if redactionMode == RedactionMode.Mask and detection.masked_value:
                        drawing.text(
                            (x0 + 2, y0 + 1),
                            detection.masked_value,
                            fill=(0, 0, 0),
                            font=ImageFont.load_default(),
                        )
                imageFormat = "PNG" if mimeType == "image/png" else "JPEG"
                saveOptions = {"format": imageFormat}
                if imageFormat == "JPEG":
                    saveOptions["quality"] = 95
                image.save(outputPath, **saveOptions)
        except (OSError, UnidentifiedImageError) as error:
            raise PermanentWorkerError("Image redaction failed", "redact.image") from error

    @staticmethod
    def _fillColor(mode: RedactionMode) -> tuple[float, float, float]:
        if mode == RedactionMode.Blackout:
            return (0.0, 0.0, 0.0)
        return (1.0, 1.0, 1.0)
