"""Write the list of IAM actions that accept no resource, from AWS's service reference.

Run it now and then: python scripts/update_star_only.py
See https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html
"""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from urllib.request import urlopen

SOURCE = "https://servicereference.us-east-1.amazonaws.com/"
TARGET = Path(__file__).resolve().parents[1] / "src/awsherlock/star_only.txt"


def read(url: str) -> object:
    with urlopen(url, timeout=20) as answer:  # noqa: S310 - only the address above
        return json.load(answer)


def main() -> None:
    services = [entry for entry in read(SOURCE) if entry["url"].startswith(SOURCE)]
    with ThreadPoolExecutor(8) as pool:
        documents = list(pool.map(read, [entry["url"] for entry in services]))
    lines = []
    for entry, document in zip(services, documents, strict=True):
        names = sorted(a["Name"] for a in document["Actions"] if not a.get("Resources"))
        if names:
            lines.append(" ".join([entry["service"], *names]))
    TARGET.write_text("\n".join(sorted(lines)) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(lines)} services, {sum(line.count(' ') for line in lines)} actions")


if __name__ == "__main__":
    main()
