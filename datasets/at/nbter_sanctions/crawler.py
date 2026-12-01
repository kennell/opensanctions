import re
import subprocess
from hashlib import sha256
from urllib.parse import urlsplit

from rigour.mime.types import PDF

from zavod import Context, Entity
from zavod import helpers as h
from zavod.archive import dataset_artifact_path

RIS_URL = (
    "https://www.ris.bka.gv.at/NormDokument.wxe?"
    "Abfrage=Bundesnormen&Gesetzesnummer=20012831&Paragraf=19"
)
PRESERVATION = (
    "Die Verordnung (Kundmachung) der Oesterreichischen Nationalbank DL 2/2002 "
    "in der Fassung der Verordnung (Kundmachung) DL 1/2009 gilt als Verordnung "
    "nach § 2 Abs. 1 dieses Bundesgesetzes und erstreckt sich auf sämtliche "
    "Vermögenswerte der darin genannten Personen und Einrichtungen. "
)
OENB_SCOPE = (
    "Gemäß § 19 Abs 1 Sanktionengesetz 2024 (SanktG) gilt die Verordnung "
    "(Kundmachung) der Oesterreichischen Nationalbank DL 2/2002 in der Fassung "
    "der Verordnung (Kundmachung) DL 1/2009 als Verordnung nach § 2 Abs. 1 "
    "SanktG und erstreckt sich auf sämtliche Vermögenswerte der darin genannten Personen."
)
NOTICE_DIGESTS = {
    "2/2002": "73690b929c5acf103d1e2a755b593cbc7304429e63c5f3db6636ae713075afed",
    "1/2009": "433b09b1dd7b8c251262e18aad5c7c67fc7e0550df4123bd2f4577030eaa91a4",
}
# Fingerprint of the reviewed bullet text after joining line wraps. This also
# detects extraction damage within a bullet, even when counts still agree.
SECTION_DIGEST = "4843ca6846e1d22a27777db4001c40795bd627f3fbc77580c0fc6e08ed56aeba"
ETA = "Euskadi Ta Askatasuna"
BASE_ALIASES = {
    "Loyalist Volunteer Force": "Loyalistische Freiwilligentruppe",
    "Orange Volunteers": "Orange-Freiwilligentruppe",
    "Grupos de Resistencia Antifascista Primero de Octubre": (
        "Gruppen des antifaschistischen Widerstands des 1. Oktober"
    ),
}
ETA_REASON = "Teil der in Ziffer 2 lit. b genannten terroristischen Vereinigung E.T.A."
PERSON = re.compile(
    r"(?P<last>[^,]+), (?P<first>[^,]+), geboren am "
    r"(?P<birth_date>\d{1,2}\.(?:\d{1,2}\.| [A-Za-zä]+ )\d{4}) in "
    r"(?P<birth_place>.+), Personalausweis Nr\. (?P<card>\d{2}\.\d{3}\.\d{3}) "
    r"[–-] (?P<reason>„E\.T\.A\.?“\-Aktivist(?:in)?(?:[,;] Mitglied von .+)?)\)?"
)


def verify_legal_basis(context: Context) -> None:
    doc = context.fetch_html(RIS_URL)
    preservation = h.xpath_element(
        doc,
        "//ol[@class='wai-absatz-list']/li[1]/div/div/span/span[@aria-hidden='true']",
    )
    expiry = h.xpath_element(doc, "//div[h3='Außerkrafttretensdatum']")
    if (
        not h.element_text(preservation).startswith(PRESERVATION)
        or h.element_text(expiry) != "Außerkrafttretensdatum"
    ):
        raise ValueError("The current RIS text of SanktG 2024 § 19(1) has changed")


def fetch_notices(context: Context) -> tuple[dict[str, str], bytes]:
    doc = context.fetch_html(context.data_url, absolute_links=True)
    scope = h.xpath_element(
        doc,
        "//h6[contains(., 'Maßnahmen zur Bekämpfung des Terrorismus')]/following-sibling::p[1]",
    )
    if h.element_text(scope) != OENB_SCOPE:
        raise ValueError(
            "The OeNB's explanation of the applicable regulation has changed"
        )
    links = h.xpath_elements(
        doc, "//a[contains(., 'Kundmachung DL ')]", expect_exactly=2
    )
    urls: dict[str, str] = {}
    documents: dict[str, bytes] = {}
    for link in links:
        match = re.search(r"Kundmachung DL (\d+/\d+)\b", h.element_text(link))
        url = link.get("href")
        if match is None or url is None:
            raise ValueError("Unexpected notice link on the OeNB legal framework page")
        notice = match[1]
        if notice not in NOTICE_DIGESTS or notice in urls:
            raise ValueError(f"Unexpected OeNB notice DL {notice}")
        if urlsplit(url).scheme != "https" or urlsplit(url).netloc != "www.oenb.at":
            raise ValueError(f"Notice DL {notice} is no longer linked to the OeNB")
        response = context.fetch_response(url)
        content = response.content
        digest = sha256(content).hexdigest()
        if digest != NOTICE_DIGESTS[notice]:
            raise ValueError(
                f"OeNB notice DL {notice} changed at {url}: SHA-256 {digest}"
            )
        path = dataset_artifact_path(
            context.dataset.name, context.version, f"DL-{notice.replace('/', '-')}.pdf"
        )
        path.write_bytes(content)
        context.export_resource(path, PDF, title=f"OeNB Kundmachung DL {notice}")
        urls[notice] = url
        documents[notice] = content
    return urls, documents["1/2009"]


def section_rows(text: str) -> tuple[list[str], list[str]]:
    text = text.replace("\f", "\n")
    # Soft hyphens mark discretionary breaks. A printed hyphen at the end of
    # a line (as in Pro-amnistía and Jarrai-Haika-Segi) is retained.
    text = re.sub(r"(\u00ad|-)[ \t]*\n[ \t]*", r"\1", text).replace("\u00ad", "")
    section = re.search(
        r"(?m)^\s*„2\. Personen, Gruppen und Organisationen im Sinne der Z 1 sind:\s*"
        r"a\) PERSONEN\s*\n(.*?)^\s*b\) GRUPPEN UND ORGANISATIONEN\s*\n(.*?)"
        r"^2\.[\s\x07]*Diese Verordnung tritt",
        text,
        re.DOTALL,
    )
    if section is None:
        raise ValueError("Could not locate the full replacement section in DL 1/2009")
    people, groups = (
        [" ".join(row.split()) for row in re.split(r"(?m)^[ \t]*−[ \t]+", part)[1:]]
        for part in section.groups()
    )
    if (len(people), len(groups)) != (31, 18):
        raise ValueError(
            f"DL 1/2009 has {len(people)} person and {len(groups)} group rows"
        )
    digest = sha256("\n".join(people + groups).encode("utf-8")).hexdigest()
    if digest != SECTION_DIGEST:
        raise ValueError(f"DL 1/2009 text extraction changed: SHA-256 {digest}")
    return people, groups


def make_person(context: Context, row: str) -> tuple[Entity, str]:
    match = PERSON.fullmatch(row)
    if match is None:
        raise ValueError(f"Unrecognized person entry in DL 1/2009: {row}")
    person = context.make("Person")
    card = match["card"]
    source_id = context.make_id("person", card)
    person.id = context.lookup_value("legacy_id", source_id, default=source_id)
    name = f"{match['last']}, {match['first']}"
    h.apply_reviewed_names(context, person, original=h.Names(name=name), lang="spa")
    person.add("firstName", match["first"], lang="spa")
    person.add("lastName", match["last"], lang="spa")
    person.add("idNumber", card)
    h.apply_date(person, "birthDate", match["birth_date"])
    place = re.sub(r"\s*\(Spanien\)$", "", match["birth_place"])
    person.add("birthPlace", re.sub(r",\s*", ", ", place), lang="spa")
    # All published birthplaces, including those identified by province alone, are in Spain.
    person.add("birthCountry", "es")
    return person, match["reason"].removesuffix(")")


def make_group(context: Context, row: str) -> Entity:
    primary, *alternatives = re.findall(r"„([^“]+)“", row)
    group = context.make("Organization")
    source_id = context.make_id("group", primary)
    group.id = context.lookup_value("legacy_id", source_id, default=source_id)
    names = h.Names(name=primary)
    if primary == "Ulster Defence Association/Ulster Freedom Fighters":
        for name in primary.split("/"):
            names.add("alias", name, lang="eng")
    for name in alternatives:
        if re.fullmatch(r"[A-Z.]+(?:/[A-Z.]+)?", name):
            for acronym in dict.fromkeys([name, *name.split("/")]):
                names.add("abbreviation", acronym)
        else:
            names.add("alias", name)
    h.apply_reviewed_names(context, group, original=names)
    return group


def designate(
    context: Context, entity: Entity, source: str, reason: str | None
) -> None:
    entity.add("topics", "sanction")
    entity.add("sourceUrl", source)
    sanction = h.make_sanction(context, entity)
    sanction.set("sourceUrl", source)
    sanction.add("authorityId", "DL 2/2002 idF DL 1/2009")
    sanction.add("status", "active", lang="eng")
    sanction.add(
        "provisions", "Einfrieren sämtlicher Vermögenswerte (§ 19 Abs. 1 SanktG 2024)"
    )
    # Publication of the replacement section, which took effect the following day.
    # Individual first-listing dates cannot be derived from this restatement.
    sanction.add("modifiedAt", "2009-03-18")
    sanction.add("reason", reason)
    h.finalize_sanction(context, sanction)
    context.emit(sanction)
    context.emit(entity)


def crawl(context: Context) -> None:
    verify_legal_basis(context)
    urls, amendment = fetch_notices(context)
    result = subprocess.run(
        ["pdftotext", "-layout", "-enc", "UTF-8", "-", "-"],
        input=amendment,
        capture_output=True,
        check=True,
        timeout=30,
    )
    people, groups = section_rows(result.stdout.decode("utf-8"))
    targets: list[tuple[Entity, str | None]] = [
        make_person(context, row) for row in people
    ]
    eta = None
    components: list[Entity] = []
    for row in groups:
        main, marker, parts = row.partition(
            "; folgende Organisationen gehören zur terroristischen Vereinigung „E.T.A.“:"
        )
        group = make_group(context, main)
        # The base notice preserves additional German name forms of these same groups.
        alias = BASE_ALIASES.get(group.first("name") or "")
        if alias is not None:
            group.add("alias", alias, lang="deu")
            group.add("sourceUrl", urls["2/2002"])
        if group.first("name") == "Solidarietin Internazionale":
            # The Italian text of the contemporaneous EU measure confirms this spelling.
            group.add("alias", "Solidarietà Internazionale", lang="ita")
            group.add(
                "sourceUrl", "https://eur-lex.europa.eu/eli/compos/2009/67/oj/ita"
            )
        targets.append((group, None))
        if marker:
            if group.first("name") != ETA or eta is not None:
                raise ValueError("Unexpected parent for the ETA component list")
            eta = group
            components = [
                make_group(context, part)
                for part in re.split(r",\s*(?![^()]*\))", parts)
            ]
    if eta is None or len(components) != 9:
        raise ValueError("Expected nine named ETA components in DL 1/2009")
    targets.extend((component, ETA_REASON) for component in components)
    if len({entity.id for entity, _ in targets}) != len(targets):
        raise ValueError("Duplicate target identity in DL 1/2009")

    source = urls["1/2009"]
    for entity, reason in targets:
        designate(context, entity, source, reason)
    for component in components:
        membership = context.make("Membership")
        membership.id = context.make_id("membership", component.id, eta.id)
        membership.add("member", component)
        membership.add("organization", eta)
        membership.add("sourceUrl", source)
        context.emit(membership)
