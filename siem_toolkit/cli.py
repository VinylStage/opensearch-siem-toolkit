"""
siem_toolkit.cli — Poetry scripts entry points

siem-download  →  siem_toolkit.cli:download_cmd
siem-vary      →  siem_toolkit.cli:vary_cmd
"""

from siem_toolkit import download, vary


def download_cmd() -> None:
    download.main()


def vary_cmd() -> None:
    vary.main()
