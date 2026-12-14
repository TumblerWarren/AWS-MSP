"""Refresh the bundled AWS service artwork and Terraform resource-to-service index.

Run with Python 3. Pass a provider ref and AWS Architecture Icons ZIP URL to
refresh from newer releases, or local archive paths for offline generation.
"""
import argparse
import io
import json
from pathlib import Path
import re
import tarfile
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
AWS_ZIP = "https://d1.awsstatic.com/onedam/marketing-channels/website/public/shared/architecture-icon-release/Icon-package_07312026.5846e92413caa21490223536cc97f1269e44fa92.zip"
PROVIDER = "25e85af253075306e7851bcd6891599a7a5ae227"


def read(source):
    if source.startswith("https://"):
        with urlopen(source, timeout=180) as response:
            return response.read()
    return Path(source).read_bytes()


def key(label):
    return re.sub(r"[^a-z0-9]", "", re.sub(r"^(?:AWS|Amazon)\s+", "", label.replace("&", " and "), flags=re.I).lower())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--icons", default=AWS_ZIP)
    parser.add_argument("--provider-ref", default=PROVIDER)
    parser.add_argument("--provider-archive")
    args = parser.parse_args()
    dest = ROOT / "public/aws-icons/catalog"
    dest.mkdir(parents=True, exist_ok=True)
    icons = {}
    with zipfile.ZipFile(io.BytesIO(read(args.icons))) as archive:
        for name in sorted(archive.namelist()):
            match = re.fullmatch(r"Architecture-Service-Icons[^/]*/[^/]+/48/Arch_(.+)_48.svg", name)
            if match:
                label = match[1].replace("-", " ")
                icon = key(label)
                if icon in icons:
                    icon += str(len(icons))
                icons[icon] = label
                (dest / f"{icon}.svg").write_bytes(archive.read(name))
    if not icons:
        raise ValueError("No AWS service icons found")
    groups = {}
    archive_url = f"https://codeload.github.com/hashicorp/terraform-provider-aws/tar.gz/{args.provider_ref}"
    with tarfile.open(fileobj=io.BytesIO(read(args.provider_archive or archive_url)), mode="r:gz") as archive:
        for member in archive:
            match = re.search(r"/website/docs/r/([\w]+)\.html\.markdown$", member.name)
            if match and member.isfile():
                header = archive.extractfile(member).read(4096).decode("utf8").split("---", 2)
                category = re.search(r'^subcategory:\s*"([^"]+)"', header[1], re.M) if len(header) >= 3 else None
                if category:
                    groups["aws_" + match[1]] = category[1]
    if not groups:
        raise ValueError("No provider resource metadata found")
    services = {}
    for label in sorted(set(groups.values())):
        # Provider categories commonly give both acronym and long service name.
        candidates = [label, *re.split(r"[()]", label)]
        icon = next((key(c.strip()) for c in candidates if key(c.strip()) in icons), None)
        if not icon:
            # Some provider names omit "Service" (e.g. Elastic Kubernetes).
            expanded = {key(part + " Service") for part in candidates if part.strip()}
            matches = expanded.intersection(icons)
            if len(matches) == 1:
                icon = matches.pop()
        if not icon:
            # Product features such as CloudWatch Logs use the parent service
            # artwork. Require a whole-word prefix to avoid lookalike names.
            words = label.split()
            for end in range(len(words) - 1, 0, -1):
                parent = key(" ".join(words[:end]))
                if parent in icons:
                    icon = parent
                    break
        services[label] = icon
    data = dict(resources=dict(sorted(groups.items())), services=services, icons=icons)
    path = ROOT / "src/awsServiceCatalog.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf8")
    print(f"{len(icons)} service icons, {len(groups)} resource types, {sum(bool(services[v]) for v in groups.values())} with matched artwork")


if __name__ == "__main__":
    main()
