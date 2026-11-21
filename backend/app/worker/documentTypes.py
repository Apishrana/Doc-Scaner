from dataclasses import dataclass


@dataclass(frozen=True)
class TextSpan:
    text: str
    bbox: tuple[float, float, float, float]
    confidence: float = 1.0


@dataclass(frozen=True)
class TextRegion:
    start: int
    end: int
    bbox: tuple[float, float, float, float]
    confidence: float


@dataclass(frozen=True)
class PageContent:
    pageNo: int
    width: float
    height: float
    text: str
    regions: tuple[TextRegion, ...]

    def regionsFor(self, start: int, end: int) -> tuple[TextRegion, ...]:
        return tuple(
            region for region in self.regions if region.start < end and region.end > start
        )


def buildPageContent(
    pageNo: int,
    width: float,
    height: float,
    spans: list[TextSpan],
) -> PageContent:
    textParts: list[str] = []
    regions: list[TextRegion] = []
    textLength = 0
    for span in spans:
        spanText = span.text.strip()
        if not spanText:
            continue
        if textParts:
            textParts.append(" ")
            textLength += 1
        start = textLength
        textParts.append(spanText)
        textLength += len(spanText)
        regions.append(
            TextRegion(start, textLength, span.bbox, min(max(span.confidence, 0.0), 1.0))
        )
    return PageContent(pageNo, width, height, "".join(textParts), tuple(regions))
