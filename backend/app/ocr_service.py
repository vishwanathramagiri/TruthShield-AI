"""
Local offline OCR service for screenshot analysis in TruthShield AI.

Uses RapidOCR (ONNX Runtime) + Pillow so screenshot text extraction runs
completely locally on Windows/macOS/Linux with zero external Tesseract install.
"""

from __future__ import annotations

import io
import re
from typing import Any

from PIL import Image, ImageOps

from .schemas import OcrTextBlock
from .url_inspector import URL_REGEX

ALLOWED_IMAGE_TYPES = {
    "image/png",
    "image/jpeg",
    "image/jpg",
    "image/webp",
    "image/bmp",
}
MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10 MB


def _clean_ocr_urls(text: str) -> list[str]:
    """Repair common OCR spacing artifacts inside URLs (e.g. 'http : // foo . com')."""
    normalized = re.sub(r"(https?)\s*:\s*/\s*/", r"\1://", text, flags=re.IGNORECASE)
    normalized = re.sub(r"(www)\s*\.\s*", r"\1.", normalized, flags=re.IGNORECASE)
    return list(dict.fromkeys(URL_REGEX.findall(normalized)))


class OCRService:
    def __init__(self) -> None:
        self._engine: Any | None = None
        self.engine_name = "rapidocr-onnxruntime"

    def _get_engine(self) -> Any:
        if self._engine is None:
            try:
                from rapidocr_onnxruntime import RapidOCR
            except ImportError as exc:
                raise RuntimeError(
                    "Screenshot OCR requires `rapidocr-onnxruntime` and `pillow`. "
                    "Install them with: pip install rapidocr-onnxruntime pillow python-multipart"
                ) from exc
            self._engine = RapidOCR()
        return self._engine

    def extract_text(self, image_bytes: bytes) -> dict[str, Any]:
        if not image_bytes:
            raise ValueError("Uploaded image file is empty.")
        if len(image_bytes) > MAX_IMAGE_BYTES:
            raise ValueError("Screenshot exceeds the 10 MB size limit.")

        try:
            with Image.open(io.BytesIO(image_bytes)) as raw_img:
                img = ImageOps.exif_transpose(raw_img).convert("RGB")
                width, height = img.size
        except Exception as exc:
            raise ValueError("Could not decode the uploaded file as a valid image.") from exc

        # Upscale very small screenshots slightly for cleaner text recognition
        min_side = min(width, height)
        if min_side < 320:
            scale = max(2, int(360 / max(min_side, 1)))
            img = img.resize((width * scale, height * scale), Image.Resampling.LANCZOS)

        buf = io.BytesIO()
        img.save(buf, format="PNG")
        prepared_bytes = buf.getvalue()

        engine = self._get_engine()
        ocr_output, _elapsed = engine(prepared_bytes)

        blocks: list[OcrTextBlock] = []
        lines: list[str] = []
        confidences: list[float] = []

        if ocr_output:
            # Sort top-to-bottom, then left-to-right for natural reading order
            def _sort_key(item: Any) -> tuple[float, float]:
                bbox = item[0]
                top_y = min(pt[1] for pt in bbox)
                left_x = min(pt[0] for pt in bbox)
                return (round(top_y / 18) * 18, left_x)

            for item in sorted(ocr_output, key=_sort_key):
                text_line = str(item[1]).strip()
                conf = float(item[2]) if len(item) > 2 else 0.0
                if not text_line:
                    continue
                lines.append(text_line)
                confidences.append(conf)
                blocks.append(OcrTextBlock(text=text_line, confidence=round(conf, 4)))

        extracted_text = "\n".join(lines).strip()
        avg_conf = round(sum(confidences) / len(confidences), 4) if confidences else 0.0
        urls_found = _clean_ocr_urls(extracted_text) if extracted_text else []

        return {
            "extracted_text": extracted_text,
            "text_blocks": blocks,
            "avg_confidence": avg_conf,
            "image_width": width,
            "image_height": height,
            "engine": self.engine_name,
            "urls_found": urls_found,
        }


ocr_service = OCRService()
