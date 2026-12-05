import os

import requests
import streamlit as st
from dotenv import load_dotenv

from categories import SCAN_CATEGORIES

load_dotenv()

# API_URL = os.getenv("SCAM_API_URL", "http://127.0.0.1:8000")
API_URL = st.secrets.get(
    "SCAM_API_URL",
    os.getenv("SCAM_API_URL", "http://127.0.0.1:8000"),
)
SCAN_TYPES = {
    details["label"]: category.value
    for category, details in SCAN_CATEGORIES.items()
}


def _valid_indicators(value):
    return isinstance(value, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("code"), str)
        and isinstance(item.get("explanation"), str)
        for item in value
    )


def _valid_scan_result(value):
    if not isinstance(value, dict):
        return False
    risk_level = value.get("risk_level")
    analyzed_urls = value.get("analyzed_urls", [])
    return (
        type(value.get("risk_score")) is int
        and 0 <= value["risk_score"] <= 100
        and isinstance(risk_level, str)
        and risk_level in {"Low", "Moderate", "High"}
        and _valid_indicators(value.get("indicators"))
        and isinstance(value.get("recommendations"), list)
        and all(isinstance(item, str) for item in value["recommendations"])
        and isinstance(value.get("disclaimer"), str)
        and isinstance(analyzed_urls, list)
        and all(
            isinstance(item, dict)
            and isinstance(item.get("scheme"), str)
            and isinstance(item.get("domain"), str)
            for item in analyzed_urls
        )
    )


def _valid_history(value):
    return isinstance(value, list) and all(
        isinstance(entry, dict)
        and isinstance(entry.get("id"), int)
        and isinstance(entry.get("created_at"), str)
        and isinstance(entry.get("scan_type"), str)
        and type(entry.get("risk_score")) is int
        and 0 <= entry["risk_score"] <= 100
        and isinstance(entry.get("risk_level"), str)
        and entry.get("risk_level") in {"Low", "Moderate", "High"}
        and _valid_indicators(entry.get("indicators"))
        for entry in value
    )


def _validation_error(response):
    try:
        payload = response.json()
    except requests.exceptions.JSONDecodeError:
        return "The API rejected the input. Check the fields and try again."
    if not isinstance(payload, dict):
        return "The API rejected the input. Check the fields and try again."
    detail = payload.get("detail")

    if isinstance(detail, str):
        return detail
    if isinstance(detail, list):
        messages = []
        for item in detail:
            if isinstance(item, dict):
                raw_location = item.get("loc", [])
                location_parts = raw_location if isinstance(raw_location, (list, tuple)) else []
                location = ".".join(str(part) for part in location_parts)
                message = item.get("msg", "Invalid input")
                if not isinstance(message, str):
                    message = "Invalid input"
                messages.append(f"{location}: {message}" if location else message)
        if messages:
            return "; ".join(messages)
    return "The API rejected the input. Check the fields and try again."


st.set_page_config(page_title="Project TRAP | Scam Awareness", page_icon="🛡️", layout="wide")

st.title("🛡️ Project TRAP")
st.subheader("Scam-awareness assistant")
st.write(
    "Check suspicious messages, emails, job offers, and links for warning signs. "
    "Each result explains its indicators and suggests safer next steps."
)
st.info(
    "Checks are advisory, not a guarantee of safety. Submitted URLs are analyzed as text only "
    "and are never opened or fetched."
)

scan_tab, history_tab = st.tabs(["Analyze", "Scan history"])

with scan_tab:
    mode = st.radio("What would you like to check?", list(SCAN_TYPES), horizontal=True)
    scan_type = SCAN_TYPES[mode]
    sender = ""
    url = ""
    subject = ""

    if scan_type == "url":
        url = st.text_input("Website URL", max_chars=2_000, placeholder="https://example.com")
        text = ""
    else:
        text_label = {
            "message": "Message text",
            "email": "Email body",
            "job_offer": "Job or internship description / offer",
        }[scan_type]
        if scan_type == "email":
            sender = st.text_input("Sender email address (optional)", max_chars=500)
            subject = st.text_input("Email subject (optional)", max_chars=500)
        elif scan_type == "job_offer":
            sender = st.text_input("Recruiter / company contact details (optional)", max_chars=500)
        else:
            sender = st.text_input("Sender details (optional)", max_chars=500)
        text = st.text_area(text_label, height=210, max_chars=20_000)
        if scan_type in {"email", "job_offer"}:
            url = st.text_input("Link included in the message (optional)", max_chars=2_000)

    include_llm = st.checkbox(
        "Request an optional Gemini explanation",
        value=False,
        help=(
            "When selected, submitted content is sent to Google Gemini. "
            "Leave unchecked to use local rules only."
        ),
    )

    if st.button("Analyze", type="primary"):
        if scan_type == "url" and not url.strip():
            st.error("Enter a website URL to analyze.")
            result = None
        elif scan_type in {"message", "job_offer"} and not text.strip():
            st.error("Enter text to analyze before submitting.")
            result = None
        elif scan_type == "email" and not any(
            value.strip() for value in (text, subject, url)
        ):
            st.error("Enter an email subject, body, or link to analyze.")
            result = None
        else:
            payload = {
                "scan_type": scan_type,
                "text": text,
                "sender": sender,
                "url": url,
                "subject": subject,
                "include_llm": include_llm,
            }
            result = None
            try:
                with st.spinner("Checking for warning signs..."):
                    response = requests.post(f"{API_URL}/scan", json=payload, timeout=15)
                response.raise_for_status()
            except requests.Timeout:
                st.error("The analysis request timed out. Try again with a shorter submission.")
            except requests.ConnectionError:
                st.error(f"Cannot connect to the analysis API at {API_URL}. Check that the API is running.")
            except requests.HTTPError as exc:
                if exc.response is not None and exc.response.status_code == 422:
                    st.error(f"Input validation failed: {_validation_error(exc.response)}")
                elif exc.response is not None and exc.response.status_code >= 500:
                    st.error("The analysis service encountered an error. Please try again later.")
                else:
                    st.error("The analysis service rejected the request. Check the API configuration.")
            except requests.RequestException:
                st.error("The analysis request failed. Please try again.")
            else:
                try:
                    candidate = response.json()
                except requests.exceptions.JSONDecodeError:
                    st.error("The analysis service returned an unreadable response. Please try again.")
                else:
                    if _valid_scan_result(candidate):
                        result = candidate
                    else:
                        st.error("The analysis service returned an incomplete or invalid result.")

        if result is not None:
            score = result["risk_score"]
            st.metric("Risk score", f"{score}/100")
            if result["risk_level"] == "High":
                st.error("High risk: multiple or higher-severity warning signs were detected.")
            elif result["risk_level"] == "Moderate":
                st.warning("Moderate risk: review the indicators carefully before responding.")
            else:
                st.info("Low risk: few configured warning signs were found; this does not prove the content is safe.")
            st.progress(score / 100)
            st.caption("Risk categories: Low 0–29 · Moderate 30–59 · High 60–100.")
            st.caption(result["disclaimer"])

            if result.get("analyzed_urls"):
                st.markdown("#### Parsed link domains")
                for parsed_url in result["analyzed_urls"]:
                    st.code(f"{parsed_url['scheme']}://{parsed_url['domain']}")

            if result.get("llm_explanation"):
                st.markdown("#### Additional AI explanation")
                st.write(result["llm_explanation"])
                st.caption(
                    "AI output may be inaccurate. Treat it as advisory, verify claims independently, "
                    "and note it does not change the rule-based score."
                )
            elif result.get("llm_error"):
                st.info(
                    "The local analysis completed successfully. The optional AI explanation "
                    "was unavailable."
                )
                with st.expander("AI service details"):
                    st.caption(result["llm_error"])
            elif include_llm and not result.get("llm_enabled", False):
                st.info(
                    "Gemini explanations are disabled in the API configuration. "
                    "The local analysis completed and no content was sent to Gemini."
                )
            else:
                st.caption(
                    "AI explanation was not requested; this scan used local rules only."
                )

            st.markdown("#### What we noticed")
            if result["indicators"]:
                for indicator in result["indicators"]:
                    message = (
                        f"**{indicator['code'].replace('_', ' ').title()}** — "
                        f"{indicator['explanation']}"
                    )
                    if indicator.get("severity", 0) > 0:
                        st.warning(message)
                    else:
                        st.info(message)
            else:
                st.success("No configured warning signs were detected. This does not prove the content is safe.")

            st.markdown("#### Recommended actions")
            for recommendation in result["recommendations"]:
                st.markdown(f"- {recommendation}")

with history_tab:
    st.caption(
        "History stores scan metadata and indicators only. Submitted messages, sender details, URLs, "
        "passwords, and OTPs are not stored."
    )
    if st.button("Refresh history"):
        st.rerun()
    entries = None
    try:
        with st.spinner("Loading scan history..."):
            response = requests.get(f"{API_URL}/history", timeout=10)
        response.raise_for_status()
    except requests.Timeout:
        st.error("Loading scan history timed out. Please try again.")
    except requests.ConnectionError:
        st.error(f"Cannot connect to the analysis API at {API_URL}. Check that the API is running.")
    except requests.HTTPError as exc:
        if exc.response is not None and exc.response.status_code >= 500:
            st.error("The history service encountered an error. Please try again later.")
        else:
            st.error("The history service rejected the request. Check the API configuration.")
    except requests.RequestException:
        st.error("Could not load scan history. Please try again.")
    else:
        try:
            candidate = response.json()
        except requests.exceptions.JSONDecodeError:
            st.error("The history service returned an unreadable response.")
        else:
            if _valid_history(candidate):
                entries = candidate
            else:
                st.error("The history service returned an invalid response.")

    if entries is not None:
        if entries:
            header = st.columns([1, 2, 1, 1, 3])
            for column, label in zip(
                header, ("Scan ID", "Date (UTC)", "Type", "Risk", "Indicators")
            ):
                column.markdown(f"**{label}**")

            for entry in entries:
                scan_type_label = entry["scan_type"].replace("_", " ").title()
                row = st.columns([1, 2, 1, 1, 3])
                row[0].write(f"#{entry['id']}")
                row[1].write(entry["created_at"])
                row[2].write(scan_type_label)
                row[3].write(
                    f"{entry['risk_level']} ({entry['risk_score']}/100)"
                )
                indicator_codes = ", ".join(
                    item["code"].replace("_", " ") for item in entry["indicators"]
                )
                row[4].write(indicator_codes or "None")

                with st.expander(
                    f"Scan #{entry['id']} · {scan_type_label} · "
                    f"{entry['risk_level']} risk ({entry['risk_score']}/100)"
                ):
                    st.caption(f"Scanned at {entry['created_at']} UTC")
                    if entry["indicators"]:
                        for indicator in entry["indicators"]:
                            st.warning(
                                f"**{indicator['code'].replace('_', ' ').title()}** — "
                                f"{indicator['explanation']}"
                            )
                    else:
                        st.success("No configured warning signs were detected.")
        else:
            st.write("No scans yet.")
