"""Optional password gate for public Streamlit deployments."""

from __future__ import annotations

import os

import streamlit as st

from config import get_settings


def _expected_password() -> str:
    settings = get_settings()
    if settings.app_password:
        return settings.app_password
    try:
        return str(st.secrets.get("APP_PASSWORD", "") or "")
    except Exception:
        return os.environ.get("APP_PASSWORD", "")


def require_login() -> None:
    """Stop the app until the user enters the configured password."""
    if st.session_state.get("authenticated"):
        return

    password = _expected_password()
    if not password:
        st.session_state.authenticated = True
        return

    st.markdown("## Login required")
    st.caption("Enter the app password to continue.")

    with st.form("login_form"):
        entered = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in", type="primary")

    if submitted:
        if entered == password:
            st.session_state.authenticated = True
            st.rerun()
        st.error("Incorrect password.")

    st.stop()
