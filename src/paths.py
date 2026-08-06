import sys
from pathlib import Path


def get_application_directory():
    """
    Uygulamanın ana klasörünü döndürür.

    Normal Python çalışmasında proje ana klasörünü,
    PyInstaller EXE çalışmasında EXE'nin bulunduğu
    klasörü kullanır.
    """

    if getattr(
        sys,
        "frozen",
        False
    ):
        return Path(
            sys.executable
        ).resolve().parent

    return Path(
        __file__
    ).resolve().parent.parent


def application_path(*parts):
    """
    Uygulamanın ana klasörüne göre dosya
    veya klasör yolu oluşturur.

    Örnek:
        application_path(
            "config",
            "fingerprints.json"
        )
    """

    return get_application_directory().joinpath(
        *parts
    )