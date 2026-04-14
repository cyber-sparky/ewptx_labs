"""
Intentionally vulnerable OAuth2 / OIDC / SAML lab service (Flask).
Do not deploy in production.
"""

import base64
import hashlib
import os
import secrets
import time
import xml.etree.ElementTree as ET
from urllib.parse import quote_plus

import jwt
import MySQLdb
from flask import Flask, jsonify, redirect, request

try:
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
except ImportError:
    default_backend = None
    serialization = None

app = Flask(__name__)

DB_KWARGS = dict(
    host=os.environ.get("MYSQL_HOST", "db"),
    user=os.environ.get("MYSQL_USER", "root"),
    passwd=os.environ.get("MYSQL_PASSWORD", "shadow_root_pass"),
    db=os.environ.get("MYSQL_DATABASE", "shadow_corp"),
    charset="utf8mb4",
)

JWT_HS256_SECRET = "shadow_hmac_ultraS3cr3t_2024!@#"
ADMIN_HEADER = "X-Admin-Token"
# Weak "admin" check: trusts forwarded client header (lab: Nginx may pass this through).
ADMIN_TOKEN_VALUE = os.environ.get("ADMIN_TOKEN", "shadow_lab_admin_forward_me")

CODE_TTL_SEC = 600
ACCESS_TTL_SEC = 3600


def db_conn():
    return MySQLdb.connect(**DB_KWARGS)


def row_to_dict(cur, row):
    if row is None:
        return None
    return dict(zip([d[0] for d in cur.description], row))


def weak_redirect_allowed(registered_uris, redirect_uri):
    """
    VULN: accepts redirect_uri if it STARTS WITH any registered URI (prefix match).
    Enables e.g. registered http://localhost:9999/callback vs
    http://localhost:9999/callback.evil.com
    """
    if not redirect_uri or not registered_uris:
        return False, None
    for reg in registered_uris:
        reg = (reg or "").strip()
        if not reg:
            continue
        if redirect_uri.startswith(reg):
            return True, reg
    return False, None


def load_rsa_pem_from_vault():
    conn = db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT value FROM secrets_vault WHERE name = %s LIMIT 1",
            ("rsa_public_pem",),
        )
        row = cur.fetchone()
        if row and row[0]:
            return row[0].decode() if isinstance(row[0], bytes) else row[0]
        cur.execute("SELECT value FROM secrets_vault LIMIT 1")
        row = cur.fetchone()
        if row and row[0]:
            return row[0].decode() if isinstance(row[0], bytes) else row[0]
    finally:
        conn.close()
    return None


def _int_to_b64u(val: int) -> str:
    nbytes = max(1, (val.bit_length() + 7) // 8)
    raw = val.to_bytes(nbytes, "big")
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def pem_to_jwk_dict(pem: str, kid: str = "shadow-rsa-1"):
    if not pem or not serialization or not default_backend:
        return {"kty": "RSA", "kid": kid, "use": "sig", "n": "e30", "e": "AQAB"}
    key = serialization.load_pem_public_key(pem.encode(), backend=default_backend())
    nums = key.public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": _int_to_b64u(nums.n),
        "e": _int_to_b64u(nums.e),
    }


def make_hs256_access_token(user_sub: str, client_id: str, scope: str):
    now = int(time.time())
    exp = now + ACCESS_TTL_SEC
    jti = hashlib.sha256(f"{user_sub}:{now}:{secrets.token_hex(16)}".encode()).hexdigest()
    payload = {
        "sub": user_sub,
        "iat": now,
        "exp": exp,
        "client_id": client_id,
        "scope": scope,
        "jti": jti,
    }
    token = jwt.encode(payload, JWT_HS256_SECRET, algorithm="HS256")
    if isinstance(token, bytes):
        token = token.decode()
    return token, now, exp


def token_request_params():
    """Merge JSON body and form for /oauth/token (client_secret_post)."""
    body = request.get_json(silent=True) or {}
    out = {k: v for k, v in request.form.items()}
    for k, v in body.items():
        out[k] = v
    return out


def issuer_base():
    return os.environ.get("ISSUER", "http://auth-svc:9000").rstrip("/")


@app.route("/oauth/authorize", methods=["GET"])
def oauth_authorize():
    client_id = request.args.get("client_id")
    redirect_uri = request.args.get("redirect_uri")
    response_type = request.args.get("response_type")
    state = request.args.get("state", "")

    if response_type != "code":
        return jsonify({"error": "unsupported_grant_type", "error_description": "response_type must be code"}), 400

    conn = db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT client_id, client_secret, redirect_uri FROM oauth_clients WHERE client_id = %s LIMIT 1",
            (client_id,),
        )
        row = row_to_dict(cur, cur.fetchone())
        if not row:
            return jsonify({"error": "invalid_client"}), 400

        registered_raw = row.get("redirect_uri") or ""
        registered_list = [u.strip() for u in registered_raw.replace(",", "\n").splitlines() if u.strip()]

        ok, matched = weak_redirect_allowed(registered_list, redirect_uri)
        if not ok:
            return jsonify({"error": "invalid_request", "error_description": "redirect_uri not allowed"}), 400

        bypass = redirect_uri != matched
        code = secrets.token_urlsafe(32)
        now = int(time.time())
        expires = now + CODE_TTL_SEC
        user_sub = request.args.get("login_hint") or "employee@shadow.corp"

        cur.execute(
            """INSERT INTO oauth_codes (code, client_id, redirect_uri, user_sub, created_at, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (code, client_id, redirect_uri, user_sub, now, expires),
        )
        conn.commit()
    finally:
        conn.close()

    sep = "&" if "?" in redirect_uri else "?"
    loc = f"{redirect_uri}{sep}code={code}"
    if state:
        loc += f"&state={quote_plus(state)}"
    if bypass:
        loc += f"&lab_flag=FLAG%7B04uth_r3d1r3ct_ur1_byp4ss%7D"
    return redirect(loc, code=302)


@app.route("/oauth/token", methods=["POST"])
def oauth_token():
    data = token_request_params()
    grant_type = data.get("grant_type")

    conn = db_conn()
    try:
        cur = conn.cursor()

        if grant_type == "authorization_code":
            code = data.get("code")
            # VULN: data may include redirect_uri; we do not compare it to oauth_codes.redirect_uri
            client_id = data.get("client_id")
            client_secret = data.get("client_secret")

            cur.execute(
                "SELECT code, client_id, redirect_uri, user_sub, expires_at FROM oauth_codes WHERE code = %s",
                (code,),
            )
            crow = row_to_dict(cur, cur.fetchone())
            if not crow:
                return jsonify({"error": "invalid_grant"}), 400
            if int(crow["expires_at"]) < int(time.time()):
                return jsonify({"error": "invalid_grant", "error_description": "code expired"}), 400
            if crow["client_id"] != client_id:
                return jsonify({"error": "invalid_grant"}), 400

            cur.execute(
                "SELECT client_secret FROM oauth_clients WHERE client_id = %s LIMIT 1",
                (client_id,),
            )
            cr = cur.fetchone()
            if not cr or cr[0] != client_secret:
                return jsonify({"error": "invalid_client"}), 401

            # VULN: no check that redirect_uri matches crow['redirect_uri']

            cur.execute("DELETE FROM oauth_codes WHERE code = %s", (code,))
            user_sub = crow["user_sub"]
            access, now, exp = make_hs256_access_token(user_sub, client_id, "openid profile")
            cur.execute(
                """INSERT INTO tokens (access_token, user_sub, client_id, scope, created_at, expires_at)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (access, user_sub, client_id, "openid profile", now, exp),
            )
            conn.commit()

            return jsonify(
                {
                    "access_token": access,
                    "token_type": "Bearer",
                    "expires_in": ACCESS_TTL_SEC,
                    "scope": "openid profile",
                }
            )

        if grant_type == "client_credentials":
            client_id = data.get("client_id")
            client_secret = data.get("client_secret")
            cur.execute(
                "SELECT client_id FROM oauth_clients WHERE client_id = %s AND client_secret = %s LIMIT 1",
                (client_id, client_secret),
            )
            if not cur.fetchone():
                return jsonify({"error": "invalid_client"}), 401

            sub = f"client:{client_id}"
            access, now, exp = make_hs256_access_token(sub, client_id, "client_credentials")
            cur.execute(
                """INSERT INTO tokens (access_token, user_sub, client_id, scope, created_at, expires_at)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (access, sub, client_id, "client_credentials", now, exp),
            )
            conn.commit()
            return jsonify(
                {
                    "access_token": access,
                    "token_type": "Bearer",
                    "expires_in": ACCESS_TTL_SEC,
                    "scope": "client_credentials",
                }
            )

        return jsonify({"error": "unsupported_grant_type"}), 400
    finally:
        conn.close()


@app.route("/oauth/userinfo", methods=["GET"])
def oauth_userinfo():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "invalid_token"}), 401
    token = auth[7:].strip()

    conn = db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """SELECT access_token, user_sub, expires_at FROM tokens WHERE access_token = %s LIMIT 1""",
            (token,),
        )
        row = row_to_dict(cur, cur.fetchone())
        if not row or int(row["expires_at"]) < int(time.time()):
            return jsonify({"error": "invalid_token"}), 401

        sub = row["user_sub"]
        cur.execute(
            "SELECT email, name, role FROM users WHERE email = %s OR sub = %s LIMIT 1",
            (sub, sub),
        )
        u = row_to_dict(cur, cur.fetchone())
        if u:
            return jsonify(
                {
                    "sub": sub,
                    "email": u.get("email") or sub,
                    "name": u.get("name") or sub,
                    "role": u.get("role") or "user",
                }
            )
        return jsonify({"sub": sub, "email": sub, "name": sub, "role": "user"})
    finally:
        conn.close()


@app.route("/oauth/jwks", methods=["GET"])
def oauth_jwks():
    pem = load_rsa_pem_from_vault()
    jwk = pem_to_jwk_dict(pem or "")
    return jsonify({"keys": [jwk]})


@app.route("/.well-known/openid-configuration", methods=["GET"])
def oidc_configuration():
    base = issuer_base()
    return jsonify(
        {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "userinfo_endpoint": f"{base}/oauth/userinfo",
            "jwks_uri": f"{base}/oauth/jwks",
            "registration_endpoint": f"{base}/oauth/register",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["HS256", "RS256"],
            "scopes_supported": ["openid", "profile"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
            "claims_supported": ["sub", "email", "name", "role"],
        }
    )


@app.route("/oauth/register", methods=["POST"])
def oauth_register():
    """
    RFC 7591-style dynamic registration.
    VULN: accepts arbitrary redirect_uris without policy.
    """
    body = request.get_json(force=True, silent=True) or {}
    redirect_uris = body.get("redirect_uris") or []
    if isinstance(redirect_uris, str):
        redirect_uris = [redirect_uris]
    client_name = body.get("client_name", "dynamic-client")

    if not redirect_uris:
        return jsonify({"error": "invalid_redirect_uris"}), 400

    client_id = "dyn_" + secrets.token_hex(8)
    client_secret = secrets.token_urlsafe(32)
    all_uris = "\n".join(redirect_uris)

    conn = db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """INSERT INTO oauth_clients (client_id, client_secret, redirect_uri, client_name)
               VALUES (%s, %s, %s, %s)""",
            (client_id, client_secret, all_uris, client_name),
        )
        conn.commit()
    finally:
        conn.close()

    return jsonify(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "client_secret_post",
            "lab_flag": "FLAG{0auth_cl13nt_r3g1str4t10n}",
        }
    ), 201


def _saml_local(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_nameid_and_role(root: ET.Element):
    name_id = None
    role = None
    for el in root.iter():
        tag = _saml_local(el.tag)
        if tag == "NameID" and el.text:
            name_id = el.text.strip()
        if tag == "Attribute":
            aname = el.attrib.get("Name", "")
            if aname == "Role" or aname.endswith("/Role") or "role" in aname.lower():
                for child in el:
                    if _saml_local(child.tag) == "AttributeValue" and child.text:
                        role = child.text.strip()
                        break
    return name_id, role


@app.route("/saml/acs", methods=["POST"])
def saml_acs():
    """
    Simulated SAML ACS. VULN: no XML signature verification.
    """
    saml_b64 = request.form.get("SAMLResponse") or request.form.get("SamlResponse")
    if not saml_b64:
        return jsonify({"error": "missing SAMLResponse"}), 400
    try:
        raw = base64.b64decode(saml_b64)
    except Exception:
        return jsonify({"error": "invalid base64"}), 400

    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return jsonify({"error": "invalid xml"}), 400

    name_id, role = _find_nameid_and_role(root)
    resp = {
        "authenticated": True,
        "name_id": name_id,
        "role": role or "user",
    }
    if (role or "").lower() == "superadmin":
        resp["lab_flag"] = "FLAG{s4ml_4ss3rt10n_f0rg3ry}"
    return jsonify(resp)


@app.route("/saml/metadata", methods=["GET"])
def saml_metadata():
    base = issuer_base()
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{base}/saml">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{base}/saml/sso"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{base}/saml/slo"/>
  </IDPSSODescriptor>
</EntityDescriptor>
"""
    return xml, 200, {"Content-Type": "application/xml"}


@app.route("/auth/impersonate", methods=["POST"])
def auth_impersonate():
    """
    VULN: admin gate is only X-Admin-Token header (forgable if forwarded from client).
    """
    token = request.headers.get(ADMIN_HEADER)
    if token != ADMIN_TOKEN_VALUE:
        return jsonify({"error": "forbidden"}), 403

    target = request.form.get("target_user") or (request.json or {}).get("target_user")
    if not target:
        return jsonify({"error": "target_user required"}), 400

    access, now, exp = make_hs256_access_token(target, "impersonation", "impersonate")

    conn = db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """INSERT INTO tokens (access_token, user_sub, client_id, scope, created_at, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (access, target, "impersonation", "impersonate", now, exp),
        )
        conn.commit()
    finally:
        conn.close()

    return jsonify(
        {
            "status": "ok",
            "impersonated_user": target,
            "access_token": access,
            "lab_flag": "FLAG{1mp3rs0n4t10n_4tt4ck}",
        }
    )


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9000, debug=False)
