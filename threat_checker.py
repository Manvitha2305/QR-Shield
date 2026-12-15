import requests

URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"

def check_urlhaus(url: str, auth_key: str | None = None) -> dict:
    """
    Optional URLhaus lookup. The URL is sent to URLhaus only when the user
    explicitly enables the lookup in the app. No target URL is visited.
    """
    if not auth_key:
        return {
            "status": "unavailable",
            "detail": "No URLhaus Auth-Key was supplied. Local heuristic analysis still works."
        }

    try:
        response = requests.post(
            URLHAUS_ENDPOINT,
            data={"url": url},
            headers={"Auth-Key": auth_key},
            timeout=8,
        )
        response.raise_for_status()
        data = response.json()
        query_status = data.get("query_status", "").lower()

        if query_status == "ok":
            return {
                "status": "malicious",
                "detail": "URLhaus returned a matching URL record."
            }
        if query_status == "no_results":
            return {
                "status": "not_found",
                "detail": "No matching URLhaus record was returned."
            }
        return {
            "status": "unavailable",
            "detail": f"Unexpected URLhaus response: {query_status or 'missing status'}"
        }
    except requests.RequestException as exc:
        return {"status": "unavailable", "detail": f"Network/API error: {exc}"}
    except ValueError:
        return {"status": "unavailable", "detail": "URLhaus returned a response that was not valid JSON."}
