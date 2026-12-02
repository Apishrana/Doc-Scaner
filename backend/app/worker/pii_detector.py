import hashlib
import ipaddress
import re
from functools import lru_cache

from models.scans import DetectionAction, Detections, PiiSeverity, PiiTypes, PiiValidator

from app.worker.config import WorkerSettings
from app.worker.documentTypes import PageContent, TextRegion
from app.worker.errors import PermanentWorkerError


_EMAIL = re.compile(
    r"(?<![A-Z0-9.!#$%&'*+/=?^_`{|}~-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+",
    re.IGNORECASE,
)
_PHONE = re.compile(r"(?<!\w)(?:\+?\d[\d ()-]{7,18}\d)(?!\w)")
_AADHAAR = re.compile(r"(?<!\d)[2-9](?:[ -]?\d){11}(?!\d)")
_PAN = re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])", re.IGNORECASE)
_PASSPORT = re.compile(r"(?<![A-Z0-9])[A-Z]\d{7}(?![A-Z0-9])", re.IGNORECASE)
_BANK_ACCOUNT = re.compile(r"(?<!\d)\d{9,18}(?!\d)")
_IFSC = re.compile(r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])", re.IGNORECASE)
_CREDIT_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PINCODE = re.compile(r"(?<!\d)[1-9]\d{5}(?!\d)")
_DRIVING_LICENSE = re.compile(
    r"(?<![A-Z0-9])(?:AN|AP|AR|AS|BR|CH|CG|DD|DL|DN|GA|GJ|HP|HR|JH|JK|KA|KL|LA|LD|MH|ML|MN|MP|MZ|NL|OD|PB|PY|RJ|SK|TN|TR|TS|UK|UP|WB)[ -]?\d{2}[ -]?(?:19|20)\d{2}[ -]?\d{7,11}(?!\d)",
    re.IGNORECASE,
)
_VOTER_ID = re.compile(r"(?<![A-Z0-9])[A-Z]{3}\d{7}(?![A-Z0-9])", re.IGNORECASE)

_REGEX_RULES: dict[str, tuple[re.Pattern[str], float]] = {
    "EMAIL": (_EMAIL, 0.99),
    "PHONE": (_PHONE, 0.90),
    "AADHAAR": (_AADHAAR, 0.98),
    "PAN": (_PAN, 0.97),
    "PASSPORT": (_PASSPORT, 0.88),
    "BANK_ACCOUNT": (_BANK_ACCOUNT, 0.90),
    "IFSC": (_IFSC, 0.98),
    "CREDIT_CARD": (_CREDIT_CARD, 0.98),
    "IP_ADDRESS": (re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE), 0.96),
    "PINCODE": (_PINCODE, 0.88),
    "DRIVING_LICENSE": (_DRIVING_LICENSE, 0.91),
    "VOTER_ID": (_VOTER_ID, 0.90),
}

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _digits(value: str) -> str:
    return "".join(character for character in value if character.isdigit())


def _hasContext(
    text: str,
    start: int,
    end: int,
    words: tuple[str, ...],
    radius: int = 40,
) -> bool:
    context = text[max(0, start - radius) : min(len(text), end + radius)].casefold()
    return any(word in context for word in words)


def _isVerhoeffValid(value: str) -> bool:
    checksum = 0
    for position, character in enumerate(reversed(value)):
        checksum = _VERHOEFF_D[checksum][
            _VERHOEFF_P[(position + 1) % 8][int(character)]
        ]
    return checksum == 0


def _isLuhnValid(value: str) -> bool:
    digits = _digits(value)
    checksum = 0
    parity = len(digits) % 2
    for index, character in enumerate(digits):
        number = int(character)
        if index % 2 == parity:
            number *= 2
            if number > 9:
                number -= 9
        checksum += number
    return 13 <= len(digits) <= 19 and checksum % 10 == 0


def _maskValue(code: str, value: str) -> str:
    digits = _digits(value)
    if code == "EMAIL" and "@" in value:
        localPart, domain = value.split("@", 1)
        if len(localPart) <= 2:
            return (localPart[:1] or "*") + "***@" + domain
        return localPart[0] + "***" + localPart[-1] + "@" + domain
    if code in {"PHONE", "AADHAAR", "BANK_ACCOUNT", "CREDIT_CARD"} and digits:
        visible = 2 if code == "PHONE" else 4
        return "*" * max(len(digits) - visible, 0) + digits[-visible:]
    if code == "PAN":
        return value[:2] + "*****" + value[-1:]
    if code == "PASSPORT":
        return value[:1] + "******" + value[-1:]
    if code == "IFSC":
        return value[:4] + "******"
    if code == "IP_ADDRESS":
        try:
            address = ipaddress.ip_address(value)
            if address.version == 4:
                return "***.***.***." + value.rsplit(".", 1)[1]
            return "****:****:****:****"
        except ValueError:
            return "***"
    if code == "PINCODE":
        return "**" + digits[-4:]
    if code == "DRIVING_LICENSE":
        return value[:2] + "********" + digits[-4:]
    if code == "VOTER_ID":
        return value[:3] + "****" + value[-3:]
    if code == "PERSON_NAME":
        return value[:1] + "***"
    if code == "DATE_OF_BIRTH":
        return "**/**/****"
    if code == "ADDRESS":
        return value[:1] + "***"
    return "***"


class PiiDetector:
    def __init__(self, settings: WorkerSettings):
        self.settings = settings

    def detectPages(
        self,
        scanJobId,
        pages: list[PageContent],
        piiTypes: list[PiiTypes],
        minConfidence: float,
    ) -> list[Detections]:
        detections: list[Detections] = []
        seen: set[tuple[int, int, str]] = set()
        nerTypes = [piiType for piiType in piiTypes if piiType.validator == PiiValidator.Ner]
        nerResults = self._detectNer(pages, nerTypes) if nerTypes else []

        for page in pages:
            for piiType in piiTypes:
                if not piiType.enabled:
                    continue
                if piiType.validator == PiiValidator.Ner:
                    candidateMatches = [item for item in nerResults if item[0] == page.pageNo and item[1] == piiType.code]
                    for _, code, start, end, confidence in candidateMatches:
                        self._appendDetection(
                            detections, seen, scanJobId, page, piiType, start, end, confidence,
                            PiiValidator.Ner, minConfidence,
                        )
                    continue
                if piiType.validator not in {PiiValidator.Regex, PiiValidator.Ocr}:
                    raise PermanentWorkerError(
                        f"Unsupported validator for PII type {piiType.code}", "detect.configure"
                    )
                rule = _REGEX_RULES.get(piiType.code.upper())
                if rule is None:
                    raise PermanentWorkerError(
                        f"No detector is configured for PII type {piiType.code}", "detect.configure"
                    )
                pattern, baseConfidence = rule
                for match in pattern.finditer(page.text):
                    value = match.group(0)
                    if not self._validMatch(piiType.code.upper(), page.text, match.start(), match.end(), value):
                        continue
                    source = PiiValidator.Ocr if piiType.validator == PiiValidator.Ocr else PiiValidator.Regex
                    self._appendDetection(
                        detections, seen, scanJobId, page, piiType, match.start(), match.end(),
                        baseConfidence, source, minConfidence,
                    )
        return detections

    @staticmethod
    def _validMatch(code: str, pageText: str, start: int, end: int, value: str) -> bool:
        digits = _digits(value)
        if code == "PHONE":
            return 10 <= len(digits) <= 15 and (
                value.lstrip().startswith("+")
                or _hasContext(pageText, start, end, ("phone", "mobile", "tel", "contact"))
            )
        if code == "AADHAAR":
            hasAadhaarContext = _hasContext(
                pageText,
                0,
                len(pageText),
                ("aadhaar", "aadhar", "uidai", "आधार"),
            )
            return len(digits) == 12 and (
                _isVerhoeffValid(digits) or hasAadhaarContext
            )
        if code == "PAN":
            return value[3].upper() in "CPHFATBLJG"
        if code == "PASSPORT":
            return _hasContext(pageText, start, end, ("passport", "travel document"))
        if code == "BANK_ACCOUNT":
            return 9 <= len(digits) <= 18 and _hasContext(
                pageText, start, end, ("account", "a/c", "acct", "bank")
            )
        if code == "CREDIT_CARD":
            return _isLuhnValid(value)
        if code == "IP_ADDRESS":
            try:
                ipaddress.ip_address(value)
                return True
            except ValueError:
                return False
        if code == "PINCODE":
            return _hasContext(pageText, start, end, ("pin code", "pincode", "postal", "zip"))
        if code == "DRIVING_LICENSE":
            return _hasContext(pageText, start, end, ("driving", "licence", "license", "dl no"))
        if code == "VOTER_ID":
            return _hasContext(pageText, start, end, ("voter", "elector", "epic"))
        return True

    def _appendDetection(
        self,
        output: list[Detections],
        seen: set[tuple[int, int, str]],
        scanJobId,
        page: PageContent,
        piiType: PiiTypes,
        start: int,
        end: int,
        baseConfidence: float,
        source: PiiValidator,
        minConfidence: float,
    ) -> None:
        value = page.text[start:end]
        regions = page.regionsFor(start, end)
        if not value or not regions:
            return
        recognitionConfidence = sum(region.confidence for region in regions) / len(regions)
        if (
            piiType.code.upper() == "PAN"
            and _hasContext(
                page.text,
                start,
                end,
                ("pan", "permanent account number"),
                radius=100,
            )
        ):
            # PAN-shaped text next to its explicit document label is strong evidence;
            # Tesseract often under-reports confidence on photographed, glossy cards.
            recognitionConfidence = max(recognitionConfidence, 0.75)
        confidence = min(max(baseConfidence * recognitionConfidence, 0.0), 1.0)
        if confidence < minConfidence:
            return
        x0 = min(region.bbox[0] for region in regions)
        y0 = min(region.bbox[1] for region in regions)
        x1 = max(region.bbox[2] for region in regions)
        y1 = max(region.bbox[3] for region in regions)
        if x1 <= x0 or y1 <= y0:
            return
        valueHash = hashlib.sha256(value.encode("utf-8")).hexdigest()
        key = (piiType.id or 0, page.pageNo, valueHash)
        if key in seen:
            return
        seen.add(key)
        output.append(
            Detections(
                scan_job_id=scanJobId,
                pii_type_id=piiType.id,
                page_no=page.pageNo,
                bbox={"x0": round(x0), "y0": round(y0), "x1": round(x1), "y1": round(y1)},
                masked_value=_maskValue(piiType.code.upper(), value),
                value_hash=valueHash,
                confidence=confidence,
                source=source,
                action=DetectionAction.Pending,
            )
        )

    def _detectNer(
        self, pages: list[PageContent], nerTypes: list[PiiTypes]
    ) -> list[tuple[int, str, int, int, float]]:
        if not nerTypes:
            return []
        try:
            nlp = _loadNerModel(self.settings.nerModel)
        except Exception as error:
            raise PermanentWorkerError(
                f"Configured local NER model is unavailable: {self.settings.nerModel}",
                "detect.ner.configure",
            ) from error

        enabledCodes = {piiType.code.upper() for piiType in nerTypes if piiType.enabled}
        results: list[tuple[int, str, int, int, float]] = []
        for page in pages:
            nerDoc = nlp(page.text)
            for entity in nerDoc.ents:
                context = page.text[max(0, entity.start_char - 45) : min(len(page.text), entity.end_char + 45)].casefold()
                if "PERSON_NAME" in enabledCodes and entity.label_ == "PERSON":
                    results.append((page.pageNo, "PERSON_NAME", entity.start_char, entity.end_char, 0.86))
                if "ADDRESS" in enabledCodes and entity.label_ in {"GPE", "LOC", "FAC"}:
                    if any(word in context for word in ("address", "residing", "residence", "street", "city", "state", "located")):
                        results.append((page.pageNo, "ADDRESS", entity.start_char, entity.end_char, 0.80))
                if "DATE_OF_BIRTH" in enabledCodes and entity.label_ == "DATE":
                    if any(word in context for word in ("dob", "date of birth", "born", "birth")):
                        results.append((page.pageNo, "DATE_OF_BIRTH", entity.start_char, entity.end_char, 0.92))
        return results


@lru_cache(maxsize=2)
def _loadNerModel(modelName: str):
    import spacy

    return spacy.load(modelName)
