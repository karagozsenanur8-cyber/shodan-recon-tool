import json
from datetime import date
from ipaddress import ip_address
from pathlib import Path


SUPPORTED_SCHEMA_VERSION = 1


def _clean_text(value):
    return str(value or "").strip()


def _validate_build_date(value):
    clean_value = _clean_text(value)

    if not clean_value:
        return "", None

    try:
        date.fromisoformat(clean_value)
    except ValueError:
        return clean_value, "YYYY-AA-GG biçiminde olmalıdır."

    return clean_value, None


def _classify_ip(value):
    clean_value = _clean_text(value)

    if not clean_value:
        return "", "missing", False, "public_ip zorunludur."

    try:
        parsed_ip = ip_address(clean_value)
    except ValueError:
        return clean_value, "invalid", False, "Geçerli bir IP adresi değildir."

    normalized_ip = str(parsed_ip)

    if parsed_ip.is_global:
        return normalized_ip, "public", True, None

    if parsed_ip.is_private:
        return normalized_ip, "private", False, None

    return normalized_ip, "non_global", False, None


def _validate_port(value):
    if isinstance(value, bool):
        return value, "public_port tam sayı olmalıdır."

    try:
        port = int(value)
    except (TypeError, ValueError):
        return value, "public_port tam sayı olmalıdır."

    if not 1 <= port <= 65535:
        return port, "public_port 1 ile 65535 arasında olmalıdır."

    return port, None


def _normalize_camera(camera, index):
    errors = []

    if not isinstance(camera, dict):
        return {
            "source_index": index,
            "asset_id": "",
            "inventory_valid": False,
            "validation_errors": ["Kamera kaydı bir JSON nesnesi olmalıdır."],
            "shodan_searchable": False,
            "ip_type": "invalid"
        }

    asset_id = _clean_text(camera.get("asset_id"))
    if not asset_id:
        errors.append("asset_id zorunludur.")

    normalized_ip, ip_type, searchable, ip_error = _classify_ip(
        camera.get("public_ip")
    )
    if ip_error:
        errors.append(ip_error)

    port, port_error = _validate_port(camera.get("public_port"))
    if port_error:
        errors.append(port_error)

    build_date, build_error = _validate_build_date(camera.get("build_date"))
    if build_error:
        errors.append(f"build_date {build_error}")

    return {
        "source_index": index,
        "asset_id": asset_id,
        "public_ip": normalized_ip,
        "public_port": port,
        "expected_vendor": _clean_text(camera.get("expected_vendor")),
        "model": _clean_text(camera.get("model")),
        "firmware_version": _clean_text(camera.get("firmware_version")),
        "build_date": build_date,
        "location": _clean_text(camera.get("location")),
        "ip_type": ip_type,
        "shodan_searchable": searchable and port_error is None,
        "inventory_valid": not errors,
        "validation_errors": errors
    }


def _mark_duplicates(cameras):
    asset_ids = {}
    endpoints = {}

    for camera in cameras:
        asset_id = camera.get("asset_id", "")
        if asset_id:
            asset_ids.setdefault(asset_id.casefold(), []).append(camera)

        ip_value = camera.get("public_ip", "")
        port = camera.get("public_port")
        if ip_value and isinstance(port, int) and not isinstance(port, bool):
            endpoints.setdefault((ip_value, port), []).append(camera)

    for duplicate_group in asset_ids.values():
        if len(duplicate_group) > 1:
            for camera in duplicate_group:
                camera["validation_errors"].append(
                    "asset_id envanter içinde benzersiz olmalıdır."
                )

    for duplicate_group in endpoints.values():
        if len(duplicate_group) > 1:
            for camera in duplicate_group:
                camera["validation_errors"].append(
                    "public_ip ve public_port çifti tekrar ediyor."
                )

    for camera in cameras:
        camera["inventory_valid"] = not camera["validation_errors"]
        camera["shodan_searchable"] = (
            camera["shodan_searchable"] and camera["inventory_valid"]
        )


def load_inventory(file_path):
    """
    Şirket kamera JSON dosyasını yükler, normalleştirir ve doğrular.

    Yapısal dosya hataları exception üretir. Kamera satırı hataları ise
    ilgili kaydın validation_errors alanına yazılır; diğer kayıtların
    analiz edilmesini engellemez.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Envanter dosyası bulunamadı: {path}")

    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"Envanter dosyası geçerli JSON değil: satır {error.lineno}, "
            f"sütun {error.colno}."
        ) from None

    if not isinstance(data, dict):
        raise ValueError("Envanter JSON kökü bir nesne olmalıdır.")

    schema_version = data.get("schema_version")
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        raise ValueError(
            f"Desteklenmeyen schema_version: {schema_version}. "
            f"Desteklenen sürüm: {SUPPORTED_SCHEMA_VERSION}."
        )

    raw_cameras = data.get("cameras")
    if not isinstance(raw_cameras, list):
        raise ValueError("Envanter JSON içindeki 'cameras' alanı liste olmalıdır.")

    cameras = [
        _normalize_camera(camera, index)
        for index, camera in enumerate(raw_cameras, start=1)
    ]
    _mark_duplicates(cameras)

    valid_count = sum(camera["inventory_valid"] for camera in cameras)
    searchable_count = sum(camera["shodan_searchable"] for camera in cameras)
    private_count = sum(camera.get("ip_type") == "private" for camera in cameras)

    return {
        "schema_version": schema_version,
        "company": _clean_text(data.get("company")),
        "source_file": str(path),
        "cameras": cameras,
        "summary": {
            "total_count": len(cameras),
            "valid_count": valid_count,
            "invalid_count": len(cameras) - valid_count,
            "shodan_searchable_count": searchable_count,
            "private_ip_count": private_count
        }
    }