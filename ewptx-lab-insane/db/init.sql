CREATE DATABASE IF NOT EXISTS shadow_corp;
USE shadow_corp;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uuid CHAR(36) NOT NULL UNIQUE,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(200),
    role ENUM('user','editor','moderator','admin','superadmin') DEFAULT 'user',
    mfa_enabled TINYINT DEFAULT 0,
    mfa_secret VARCHAR(64),
    oauth_id VARCHAR(200),
    oauth_provider VARCHAR(50),
    oauth_access_token TEXT,
    api_key VARCHAR(128),
    session_token VARCHAR(255),
    reset_token VARCHAR(128),
    wallet DECIMAL(15,2) DEFAULT 0.00,
    metadata_json JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE documents (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uuid CHAR(36) NOT NULL UNIQUE,
    owner_id INT,
    title VARCHAR(300),
    content LONGTEXT,
    content_type VARCHAR(50) DEFAULT 'text',
    visibility ENUM('public','private','internal','restricted') DEFAULT 'public',
    xslt_template TEXT,
    pdf_url VARCHAR(500),
    tags JSON,
    version INT DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_id) REFERENCES users(id)
);

CREATE TABLE webhooks (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT,
    url VARCHAR(500) NOT NULL,
    secret VARCHAR(128),
    events JSON,
    is_active TINYINT DEFAULT 1,
    last_triggered TIMESTAMP NULL,
    last_response_code INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE oauth_clients (
    id INT AUTO_INCREMENT PRIMARY KEY,
    client_id VARCHAR(100) NOT NULL UNIQUE,
    client_secret VARCHAR(255) NOT NULL,
    redirect_uris JSON,
    allowed_scopes VARCHAR(500) DEFAULT 'read',
    name VARCHAR(200),
    is_confidential TINYINT DEFAULT 1
);

CREATE TABLE oauth_codes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(128) NOT NULL UNIQUE,
    client_id VARCHAR(100),
    user_id INT,
    redirect_uri VARCHAR(500),
    scope VARCHAR(200),
    used TINYINT DEFAULT 0,
    expires_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    access_token VARCHAR(255) NOT NULL,
    refresh_token VARCHAR(255),
    user_id INT,
    client_id VARCHAR(100),
    scope VARCHAR(200),
    expires_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE secrets_vault (
    id INT AUTO_INCREMENT PRIMARY KEY,
    path VARCHAR(200) NOT NULL,
    value TEXT NOT NULL,
    env VARCHAR(50) DEFAULT 'production',
    rotated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE audit_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    actor VARCHAR(100),
    action VARCHAR(100),
    target VARCHAR(200),
    ip VARCHAR(45),
    user_agent TEXT,
    request_id VARCHAR(64),
    details JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO users (uuid, username, password_hash, email, role, mfa_enabled, mfa_secret, api_key, wallet, metadata_json) VALUES
('550e8400-e29b-41d4-a716-446655440000', 'shadow_root', '$2b$12$rootHashSimulated', 'root@shadow-corp.internal', 'superadmin', 1, 'JBSWY3DPEHPK3PXP', 'sk_live_superadmin_0xdeadbeefcafebabe1337c0de', 9999999.99, '{"clearance": "OMEGA", "department": "executive"}'),
('550e8400-e29b-41d4-a716-446655440001', 'admin_ops', '$2b$12$adminHashSimulated', 'admin@shadow-corp.internal', 'admin', 1, 'GEZDGNBVGY3TQOJQ', 'sk_live_admin_fedcba9876543210deadbeef00', 500000.00, '{"clearance": "ALPHA", "department": "operations"}'),
('550e8400-e29b-41d4-a716-446655440002', 'dev_user', '$2b$12$devHashSimulated', 'dev@shadow-corp.internal', 'editor', 0, NULL, 'sk_test_dev_1234567890abcdef1234567890', 1000.00, '{"clearance": "BETA", "department": "engineering"}'),
('550e8400-e29b-41d4-a716-446655440003', 'analyst', '$2b$12$analystHashSimulated', 'analyst@shadow-corp.internal', 'user', 0, NULL, 'sk_test_analyst_abcdef1234567890abcdef', 250.00, '{"clearance": "GAMMA", "department": "intelligence"}'),
('550e8400-e29b-41d4-a716-446655440004', 'svc_pipeline', '$2b$12$svcHashSimulated', 'pipeline@internal', 'admin', 0, NULL, 'sk_svc_pipeline_MASTER_0xbaadf00dcafebabe', 0, '{"clearance": "OMEGA", "department": "infrastructure", "type": "service_account"}'),
('550e8400-e29b-41d4-a716-446655440005', 'guest_demo', '$2b$12$guestHashSimulated', 'guest@test.com', 'user', 0, NULL, NULL, 50.00, '{"clearance": "PUBLIC", "department": "none"}');

INSERT INTO documents (uuid, owner_id, title, content, content_type, visibility, xslt_template) VALUES
('doc-0001-aaaa-bbbb-ccccddddeeee', 1, 'Executive Report Q1', 'Classified executive summary. Revenue: $45M. FLAG{d0c_1d0r_uuid_pr3d1ct10n}', 'text', 'restricted', NULL),
('doc-0002-aaaa-bbbb-ccccddddeeee', 1, 'Infrastructure Topology', '10.0.0.0/8 internal network. Vault at vault.internal:8200. Redis at redis:6379.', 'text', 'internal', NULL),
('doc-0003-aaaa-bbbb-ccccddddeeee', 2, 'Incident Response Plan', 'Contact shadow_root for P0 incidents. Backup key: emk_shadow_master_key_2024', 'text', 'private', NULL),
('doc-0004-aaaa-bbbb-ccccddddeeee', 3, 'API Integration Guide', 'Public API docs. Endpoint: /api/v3/. Auth via Bearer token or OAuth2.', 'text', 'public', NULL),
('doc-0005-aaaa-bbbb-ccccddddeeee', 2, 'XSLT Report Template', '<report><title>Monthly Report</title></report>', 'xml', 'internal', '<?xml version="1.0"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><html><body><h1><xsl:value-of select="report/title"/></h1></body></html></xsl:template></xsl:stylesheet>');

INSERT INTO oauth_clients (client_id, client_secret, redirect_uris, allowed_scopes, name, is_confidential) VALUES
('shadow-webapp', 'webapp_secret_2024_prod', '["http://localhost/oauth/callback","http://localhost:8080/oauth/callback"]', 'read,write,admin', 'Shadow Corp Web App', 1),
('shadow-mobile', 'mobile_secret_2024_prod', '["shadowcorp://callback","http://localhost:9999/callback"]', 'read,write', 'Shadow Corp Mobile', 0),
('third-party-analytics', 'analytics_secret_2024', '["https://analytics.example.com/callback","http://evil.com/steal"]', 'read', 'Analytics Integration', 0);

INSERT INTO webhooks (user_id, url, secret, events) VALUES
(3, 'http://localhost:9999/hook', 'whsec_dev_test_1234', '["document.created","document.updated"]'),
(2, 'http://internal-vault:7777/webhook-receiver', 'whsec_admin_prod_5678', '["user.login","security.alert"]');

INSERT INTO secrets_vault (path, value, env) VALUES
('auth/jwt/rsa-private', '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA3Tz2mr7SZiAMfQyuvBjM9OieH+5gB3stZZ5iH7uHVhl27p6X\nxy2YG3bDJTJBD2oqS1G7E5J5qONVACKT0czA3b1loilwM5AvONz3cNRDiSCpbGJG\no4rXhGp1FTrL+3IT5gQefOsEwb5QEBZ0SuK6IJWw8j6jZIHPrhqU9uW8fBXwh7Rq\n-----END RSA PRIVATE KEY-----', 'production'),
('auth/jwt/rsa-public', '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3Tz2mr7SZiAMfQyuvBjM\n9OieH+5gB3stZZ5iH7uHVhl27p6Xxy2YG3bDJTJBD2oqS1G7E5J5qONVACKT0czA\n3b1loilwM5AvONz3cNRDiSCpbGJGo4rXhGp1FTrL+3IT5gQefOsEwb5QEBZ0SuK6\n-----END PUBLIC KEY-----', 'production'),
('auth/hmac-secret', 'shadow_hmac_ultraS3cr3t_2024!@#', 'production'),
('auth/oauth/signing-key', 'oauth_sign_k3y_sh4d0w_c0rp_2024', 'production'),
('infra/redis/password', 'r3d1s_sh4d0w_p4ss_2024', 'production'),
('infra/internal-vault/master-token', 'ivt_MASTER_0xdeadbeefcafebabe1337c0de99', 'production'),
('flags/vault-breach', 'FLAG{v4ult_d33p_ch41n_br34ch}', 'production'),
('infra/pdf-service/api-key', 'pdf_svc_key_internal_only_2024', 'internal'),
('infra/webhook-svc/signing-key', 'webhook_sign_key_hmac_sha256_2024', 'internal');
