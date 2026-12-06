def ensure_password():
    """Return admin password from environment, with local-only fallback."""
    env = config.get("ADMIN_PASSWORD")
    if env:
        return env, "ADMIN_PASSWORD environment variable"

    # Vercel has a read-only filesystem; require an environment variable there.
    import os
    if os.environ.get("VERCEL") == "1":
        raise RuntimeError(
            "ADMIN_PASSWORD environment variable is required on Vercel."
        )

    # Local development fallback
    config.DATA_DIR.mkdir(exist_ok=True)
    f = config.DATA_DIR / "admin_password.txt"
    if not f.exists():
        f.write_text(secrets.token_urlsafe(9), encoding="utf-8")
    return f.read_text(encoding="utf-8").strip(), str(f)