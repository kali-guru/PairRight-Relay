PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS authorities (fingerprint TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS certs (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL,
    sign TEXT UNIQUE NOT NULL, wrap TEXT UNIQUE NOT NULL, proof TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','retired','revoked')),
    x509_sign TEXT, x509_wrap TEXT, ended INTEGER, reason TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active ON certs(name) WHERE state='active';
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY, cert TEXT NOT NULL REFERENCES certs(id), expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS challenges (
    digest TEXT PRIMARY KEY, name TEXT NOT NULL, expires INTEGER NOT NULL,
    wrap TEXT, secret BLOB
);
CREATE TABLE IF NOT EXISTS rates (
    bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS transfers (
    id TEXT PRIMARY KEY, sender TEXT NOT NULL REFERENCES certs(id),
    recipient TEXT REFERENCES certs(id), code_hash TEXT UNIQUE,
    created INTEGER NOT NULL, expires INTEGER NOT NULL, sent INTEGER,
    iv TEXT, wrapped TEXT, digest TEXT, signature TEXT, ciphertext BLOB,
    received INTEGER, receipt TEXT, bytes INTEGER NOT NULL DEFAULT 0, plain INTEGER,
    CHECK (sender <> recipient)
);
CREATE INDEX IF NOT EXISTS by_sender ON transfers(sender);
CREATE INDEX IF NOT EXISTS by_recipient ON transfers(recipient);
CREATE INDEX IF NOT EXISTS by_expiry ON transfers(expires);

-- Discovery is explicit and tied to the session that enabled it. Expiring that
-- session deletes visibility and any unanswered requests without touching files.
CREATE TABLE IF NOT EXISTS availability (
    cert TEXT PRIMARY KEY REFERENCES certs(id),
    session TEXT NOT NULL REFERENCES sessions(token) ON DELETE CASCADE,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS offers (
    id TEXT PRIMARY KEY,
    sender TEXT NOT NULL REFERENCES certs(id),
    session TEXT NOT NULL REFERENCES sessions(token) ON DELETE CASCADE,
    recipient TEXT NOT NULL REFERENCES availability(cert) ON DELETE CASCADE,
    created INTEGER NOT NULL, expires INTEGER NOT NULL,
    UNIQUE(sender, recipient), CHECK (sender <> recipient)
);
CREATE INDEX IF NOT EXISTS incoming_offers ON offers(recipient);


-- Larger transfers arrive in separately encrypted parts. The plain length and the
-- ordered part digests form the manifest that the sender signs.
CREATE TABLE IF NOT EXISTS parts (
    transfer TEXT NOT NULL REFERENCES transfers(id) ON DELETE CASCADE,
    position INTEGER NOT NULL, digest TEXT NOT NULL, data BLOB NOT NULL,
    PRIMARY KEY (transfer, position)
);

-- Operator-controlled enrollment. Tokens are stored as hashes and used once.
CREATE TABLE IF NOT EXISTS tokens (
    hash TEXT PRIMARY KEY, name TEXT, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS applications (
    name TEXT PRIMARY KEY, sign TEXT UNIQUE NOT NULL, wrap TEXT UNIQUE NOT NULL,
    created INTEGER NOT NULL, expires INTEGER NOT NULL
);
