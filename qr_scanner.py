import cv2
import numpy as np
from PIL import Image

def decode_qr(pil_image: Image.Image):
    """Decode the first QR payload from a PIL image. Returns text or None."""
    if not isinstance(pil_image, Image.Image):
        raise TypeError("Expected a PIL image.")
    rgb = np.array(pil_image.convert("RGB"))
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    detector = cv2.QRCodeDetector()
    decoded, points, _ = detector.detectAndDecode(bgr)
    decoded = decoded.strip() if decoded else ""
    return decoded or None
