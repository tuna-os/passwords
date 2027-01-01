"""A stand-in Bitwarden server, for the official `bw`.

`bitwarden-server.py DIR` picks a port, writes its certificate to DIR/cert.pem and its address to
DIR/url. Every account has the same vault and password, and its name says how it signs in:
sam@ (password), app@ (authenticator), many@ (authenticator, YubiKey and email), mail@ (email),
duo@ (only Duo), new@ (a code for a new device), sso@ (the company's page), old@ (a server
that doesn't know everything). The code is 123456.
"""
import base64, datetime, functools, hashlib, hmac, ipaddress, json, os, ssl, sys, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

PASSWORD, CODE, ITER = "correct horse battery", "123456", 600000
b64 = lambda b: base64.b64encode(b).decode()
def enc(data, key):
    if isinstance(data, str): data = data.encode()
    p = padding.PKCS7(128).padder(); data = p.update(data) + p.finalize()
    iv = os.urandom(16); e = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    ct = e.update(data) + e.finalize()
    return f"2.{b64(iv)}|{b64(ct)}|{b64(hmac.digest(key[32:], iv + ct, 'sha256'))}"
UK = os.urandom(64)
@functools.cache
def keys(email):
    """The password's hash and the vault's key, as this address's account has them."""
    mk = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), email.encode(), ITER)
    exp = lambda info: HKDFExpand(hashes.SHA256(), 32, info).derive(mk)
    return b64(hashlib.pbkdf2_hmac("sha256", mk, PASSWORD.encode(), 1)), enc(UK, exp(b"enc") + exp(b"mac"))
WAYS = {"app": [0], "many": [0, 3, 1], "mail": [1], "duo": [2]}
rk = rsa.generate_private_key(65537, 2048)
PRIV = enc(rk.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), UK)
PUB = b64(rk.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
UID = str(uuid.uuid4()); NOW = "2027-01-01T12:00:00.000Z"
def item(n, name, user, pw, uri, totp=None, reprompt=0):
    E = lambda v: None if v is None else enc(v, UK)
    login = dict(username=E(user), password=E(pw), totp=E(totp), passwordRevisionDate=None, autofillOnPageLoad=None,
                 uri=E(uri), uris=[dict(uri=E(uri), match=None, uriChecksum=E(b64(hashlib.sha256(uri.encode()).digest())))], fido2Credentials=None)
    return dict(id=f"00000000-0000-4000-8000-{n:012d}", organizationId=None, folderId=None, type=1, name=E(name), notes=None,
        login=login, data=None, favorite=False, edit=True, viewPassword=True, permissions=dict(delete=True, restore=True), organizationUseTotp=True, revisionDate=NOW, creationDate=NOW,
        deletedDate=None, archivedDate=None, reprompt=reprompt, key=None, collectionIds=[], fields=None, attachments=None, passwordHistory=None, card=None, identity=None, secureNote=None, sshKey=None, object="cipherDetails")
ITEMS = [item(1, "GitHub", "octocat", "gh-Secret,\"1\"", "https://github.com", "JBSWY3DPEHPK3PXP"),
         item(2, "GitLab", "sam", "gl-secret-2", "https://gitlab.com"),
         item(3, "Example Bank", "sam@example.org", "bank-secret-3", "https://bank.example.org", reprompt=1),
         item(4, "Mail", "sam@example.org", "mail-secret-4", "https://mail.example.org")]
def mpu(email):
    return dict(kdf=dict(kdfType=0, iterations=ITER, memory=None, parallelism=None), masterKeyEncryptedUserKey=keys(email)[1], masterKeyWrappedUserKey=keys(email)[1], salt=email)
AK = dict(publicKeyEncryptionKeyPair=dict(wrappedPrivateKey=PRIV, publicKey=PUB, signedPublicKey=None, object="publicKeyEncryptionKeyPair"), signatureKeyPair=None, securityState=None, object="privateKeys")
def jwt(email):
    u = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    t = int(time.time())
    return u({"alg": "RS256", "typ": "JWT"}) + "." + u(dict(nbf=t, exp=t + 7200, iss="x", sub=UID, email=email, email_verified=True, name="Sam", premium=True, sstamp="s", device="d", scope=["api", "offline_access"], amr=["Application"], client_id="cli")) + ".c2ln"
def profile(email): return dict(id=UID, name="Sam", email=email, emailVerified=True, premium=True, premiumFromOrganization=False, masterPasswordHint=None, culture="en-US", twoFactorEnabled=False, key=keys(email)[1], privateKey=PRIV, accountKeys=AK, securityStamp="s", forcePasswordReset=False, usesKeyConnector=False, avatarColor=None, creationDate=NOW, verifyDevices=True, organizations=[], providers=[], providerOrganizations=[], object="profile")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): print(self.command, self.path, file=sys.stderr, flush=True)
    def out(self, o, code=200):
        b = json.dumps(o).encode(); self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def fail(self, message, why):
        self.out(dict(error="invalid_grant", error_description=why, ErrorModel=dict(Message=message, Object="error")), 400)
    def tokens(self, email):
        key = keys(email)[1]
        return dict(access_token=jwt(email), expires_in=7200, token_type="Bearer", refresh_token=email, scope="api offline_access", Key=key, PrivateKey=PRIV, AccountKeys=AK, Kdf=0, KdfIterations=ITER, KdfMemory=None, KdfParallelism=None, ResetMasterPassword=False, ForcePasswordReset=False, ApiUseKeyConnector=False, MasterPasswordPolicy=None, UserDecryptionOptions=dict(HasMasterPassword=True, MasterPasswordUnlock=mpu(email) | {"object": "masterPasswordUnlock"}, Object="userDecryptionOptions"))
    def email(self):
        part = self.headers["Authorization"].split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["email"]
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(); p = self.path
        if "prelogin" in p: return self.out(dict(kdf=0, kdfIterations=ITER, kdfSettings=dict(kdfType=0, iterations=ITER), salt=json.loads(body)["email"]))
        if "connect/token" in p:
            from urllib.parse import parse_qs
            f = {k: v[0] for k, v in parse_qs(body).items()}
            if f["grant_type"] == "refresh_token":
                return self.out(self.tokens(f["refresh_token"]))
            if f["grant_type"] == "authorization_code":
                return self.out(self.tokens("sso@example.org"))
            email = f["username"]
            who = email.split("@")[0]
            if f.get("password") != keys(email)[0]:
                return self.fail("Username or password is incorrect. Try again.", "invalid_username_or_password")
            if who in WAYS and f.get("twoFactorToken") != CODE:
                if "twoFactorToken" in f:
                    return self.fail("Two-step token is invalid. Try again.", "invalid_two_factor")
                return self.out(dict(error="invalid_grant", error_description="Two factor required.", TwoFactorProviders=WAYS[who], TwoFactorProviders2={str(w): {"Email": "s***@example.org"} if w == 1 else None for w in WAYS[who]}), 400)
            if who == "new" and f.get("newDeviceOtp") != CODE:
                if "newDeviceOtp" in f:
                    return self.fail("Invalid New Device OTP. Try again.", "invalid_new_device_otp")
                return self.fail("new device verification required", "device_error")
            return self.out(self.tokens(email))
        if "user-key-id" in p and self.email().startswith("old@"): return self.out({}, 404)
        self.out({})
    def do_GET(self):
        p = self.path
        if "/sync" in p: return self.out(dict(profile=profile(self.email()), folders=[], collections=[], ciphers=ITEMS, domains=None, policies=[], policiesV2=[], sends=[], userDecryption=dict(masterPasswordUnlock=mpu(self.email())), object="sync"))
        if "revision-date" in p: return self.out(int(time.time() * 1000))
        if "/config" in p: return self.out(dict(version="2026.11.0", gitHash="x", server=None, environment={}, featureStates={}, push=None, communication=None, settings=dict(disableUserRegistration=False), object="config"))
        if "profile" in p: return self.out(profile(self.email()))
        self.out({}, 404)

home = sys.argv[1]
name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(rk.public_key()).serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .add_extension(x509.BasicConstraints(True, None), True).sign(rk, hashes.SHA256()))
def write(name, data):
    with open(os.path.join(home, name + ".new"), "wb") as f: f.write(data)
    os.replace(os.path.join(home, name + ".new"), os.path.join(home, name))
write("cert.pem", cert.public_bytes(serialization.Encoding.PEM))
write("key.pem", rk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
s = ThreadingHTTPServer(("127.0.0.1", 0), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(home + "/cert.pem", home + "/key.pem"); s.socket = c.wrap_socket(s.socket, server_side=True)
write("url", f"https://localhost:{s.server_port}".encode())
s.serve_forever()
