/*
    Tests for passwords, hashes and secrets.

    Original pattern RegExes mostly from
    https://raw.githubusercontent.com/dxa4481/truffleHog/dev/scripts/searchOrg.py

    ONE RULE PER PROVIDER AND KIND
    ------------------------------
    Each rule covers one provider and one kind of credential, and says so in
    its meta, which the scanner copies onto every finding:

      provider     who issued the credential: aws, gcp, github ... or
                   "generic" for formats no single vendor owns (PEM keys,
                   JWTs, connection strings)
      kind         "secret"      grants access on its own, rotate it
                   "identifier"  names a credential but is not one, such as
                                 an AWS access key id. Worth reporting, as a
                                 secret is rarely far away, and it is what
                                 ties a finding to an account.
      description  what the finding is, in words, shown in output
      mask         optional. "line" masks from the match to the end of the
                   line in the finding's context, for a pattern that matches
                   a marker in front of the secret rather than the secret

    A provider with both kinds has two rules: AWS_KEY_ID and AWS_SECRET.

    WHOLE-FILE SCANNING
    -------------------
    run.py matches a whole file first, then re-matches each line that had a
    hit. A condition with a "not" in it must therefore be local to each
    match (`not $x in (@m[i] .. @m[i] + !m[i])`), never "not $x anywhere":
    over a whole file, "anywhere" is the whole file, and a digest on line 9
    would hide a token on line 40.

    NOTE ON REGEX STYLE
    -------------------
    These patterns are matched by YARA, not Python. Two rules of thumb:

      1. Do not escape quotes or backslashes as if this were a Python string
         literal. A class written `['\\"\\\\s]` is read by YARA as the set
         { ' , \ , " , s } -- it does NOT include whitespace.

      2. Never end a pattern with `\b` immediately after a non-word character
         (a quote, `=`, whitespace). A word boundary cannot exist between two
         non-word characters, so the pattern can never match.

    Both mistakes silently disable a rule rather than erroring, so every new
    pattern must have a sample in tests/test_rules.py.

    YARA's regex engine has no lookahead/lookbehind -- do not use (?=) or (?<=).
*/

import "math"

/*
    ===================================================================
    Allowlist and advisory
    ===================================================================
*/

/*
    Credentials that are structurally real but belong to nobody: vendors
    publish them in their own documentation, so they turn up in any repo
    that has a test exercising that vendor.

    This rule detects rather than hides. A line it matches is still scanned
    by every other rule; the scanner suppresses those findings and reports
    the suppression, so an allowlisted line is visibly accounted for instead
    of silently absent. Putting the exclusion in a rule condition would make
    a dead pattern and a deliberately ignored credential look identical.

    An `importance` of "ignored" is what marks a rule as an allowlist.
*/
rule KNOWN_PUBLIC
{
    meta:
        description = "Known Public Credential"
        provider = "generic"
        kind = "secret"
        importance = "ignored"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        /*
            Azurite (the Azure Storage emulator) ships one hard-coded account
            key, published in Microsoft's own documentation and identical in
            every install. It is structurally a storage key but is not a
            secret, and it appears in any repo that runs storage tests.
        */
        $known_public_azurite = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

        /*
            The credential pair AWS publishes in its own SigV4 documentation.
            Every signing test in every language reproduces it, because the
            documented test vectors only verify against these exact values.
            Structurally a key pair, but not anyone's key pair.
        */
        $known_public_aws_example_id = "AKIAIOSFODNN7EXAMPLE"
        $known_public_aws_example_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    condition:
        any of them
}

/*
    Entropy is measured in bits per character, and a string of n characters
    can score at most log2(n). 4.5 bits needs at least 23 distinct
    characters, so this passes random base64-style tokens and turns away hex
    digests (at most 4 bits), UUIDs and ordinary identifiers.

    The leading \b stops YARA reporting a match at every offset inside one
    token, and the loop tests each token on its own rather than only the
    first in the file.
*/
rule HIGH_ENTROPY_STRING
{
    meta:
        description = "Token Appears to be a Random String"
        provider = "generic"
        kind = "secret"
        importance = "medium"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $token = /\b[A-Za-z0-9+\/=_\-]{20,64}/

    condition:
        for any i in (1..#token) : (math.entropy(@token[i], !token[i]) >= 4.5)
}

/*
    ===================================================================
    Generic formats
    ===================================================================
*/

/*
    The patterns match a key's BEGIN marker, not the key. In a JSON key file
    the key body follows the marker on the same line, so `mask = "line"`
    tells the scanner to mask from the marker to the end of the line.
*/
rule PRIVATE_KEY
{
    meta:
        description = "Private Key"
        provider = "generic"
        kind = "secret"
        importance = "high"
        mask = "line"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $RSA_private_key = "-----BEGIN RSA PRIVATE KEY-----"
        $OPENSSH_private_key = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $DSA_private_key = "-----BEGIN DSA PRIVATE KEY-----"
        $EC_private_key = "-----BEGIN EC PRIVATE KEY-----"
        $PGP_private_key = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
        $PKCS8_private_key = "-----BEGIN PRIVATE KEY-----"
        $PKCS8_encrypted_key = "-----BEGIN ENCRYPTED PRIVATE KEY-----"
        $SSH2_private_key = "-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----"
        $PuTTY_private_key = "PuTTY-User-Key-File-"
        $age_secret_key = /\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b/

    condition:
        any of them
}

rule JWT
{
    meta:
        description = "JSON Web Token"
        provider = "generic"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $jwt_token = /\beyJ[0-9A-Za-z_\-]{8,}\.eyJ[0-9A-Za-z_\-]{8,}\.[0-9A-Za-z_\-]{16,}/

    condition:
        any of them
}

/*
    Documentation is full of connection strings, so this rule has to
    separate a real credential from an illustrative one. Two defences:

      1. The credential character class excludes the interpolation and
         bracket characters -- { } < > $ % ( ) * ` -- so templated forms
         such as {client_secret}, <password> and ${DB_PASS} never match.

      2. The condition subtracts $placeholder*, which catches the wordy
         stand-ins (YOUR_SECRET, CHANGEME, REDACTED) that are otherwise
         indistinguishable from a real value. The subtraction is scoped to
         each connection string's own span, so a placeholder elsewhere in
         the file does not hide a real one.
*/
rule CONNECTION_STRING
{
    meta:
        description = "Credential Embedded in Connection String"
        provider = "generic"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        // scheme://user:password@host
        $password_in_uri = /\b[a-z][a-z0-9+.\-]{2,15}:\/\/[^\/\s:@"'{}<>$%()*`\\]{1,64}:[^\/\s:@"'{}<>$%()*`\\]{3,64}@[a-z0-9.\-]{1,256}/ nocase

        // Named credentials in ODBC / ADO / libpq style connection strings.
        // The leading [;"'] anchors this to a key=value;key=value chain --
        // without it the pattern matches ordinary code such as the C
        // statement `u->password = passwdp;`.
        $odbc_password = /[;"']\s*(pwd|password)\s*=\s*[^;\s"'{}<>$%()*`\\]{4,64};/ nocase
        $mongodb_uri = /\bmongodb(\+srv)?:\/\/[^\/\s:@"'{}<>$%()*`\\]{1,64}:[^\/\s:@"'{}<>$%()*`\\]{3,64}@/ nocase

        // "your_secret", "YOUR_CLIENT_ID", "mytoken", "myusername"
        $placeholder_your = /\b(your|my)[_\-]?(client[_\-]?|api[_\-]?|access[_\-]?)?(secret|password|passwd|token|key|id|user(name)?)\b/ nocase
        $placeholder_generic = /\b(changeme|change[_\-]me|redacted|placeholder|insert[_\-]?your|s3cr3t|hunter2|xxxx|\.\.\.)/ nocase
        // "user:password", "admin:secret", "user:token123", "id:secret"
        $placeholder_example = /\b(user(name)?|login|admin|example|sample|dummy|test|foo|bar|id|client[_\-]?id):(pass(word|wd)?|secret|token|key|cred(ential)?s?)[0-9]{0,4}\b/ nocase

    condition:
        for any i in (1..#password_in_uri) : (
            not any of ($placeholder*) in (@password_in_uri[i] .. @password_in_uri[i] + !password_in_uri[i])
        )
        or for any i in (1..#odbc_password) : (
            not any of ($placeholder*) in (@odbc_password[i] .. @odbc_password[i] + !odbc_password[i])
        )
        or for any i in (1..#mongodb_uri) : (
            not any of ($placeholder*) in (@mongodb_uri[i] .. @mongodb_uri[i] + !mongodb_uri[i])
        )
}

/*
    ===================================================================
    Cloud providers
    ===================================================================
*/

rule AWS_KEY_ID
{
    meta:
        description = "AWS Access Key ID"
        provider = "aws"
        kind = "identifier"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $aws_access_key = /\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/

    condition:
        any of them
}

rule AWS_SECRET
{
    meta:
        description = "AWS Secret"
        provider = "aws"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $aws_secret_key = /aws_?secret_?access_?key['"]?[\s:=]{1,10}['"]?[0-9A-Za-z\/+]{40}/ nocase
        $aws_mws_token = /\bamzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/ nocase

    condition:
        any of them
}

/*
    A service account key file names its key in "private_key_id". The key
    itself is matched by PRIVATE_KEY; this is what ties it to an account.
*/
rule GCP_KEY_ID
{
    meta:
        description = "Google Cloud Service Account Key ID"
        provider = "gcp"
        kind = "identifier"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $gcp_private_key_id = /"private_key_id"\s*:\s*"[0-9a-f]{40}"/

    condition:
        any of them
}

rule GCP_SECRET
{
    meta:
        description = "Google Cloud Secret"
        provider = "gcp"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $gcp_api_key = /\bAIza[0-9A-Za-z_\-]{35}\b/
        $gcp_oauth_client_secret = /\bGOCSPX-[0-9A-Za-z_\-]{28}\b/
        $gcp_legacy_oauth_secret = /"client_secret"\s*:\s*"[0-9A-Za-z_\-]{24}"/
        $gcp_oauth_access_token = /\bya29\.[0-9A-Za-z_\-]{20,}/

    condition:
        any of them
}

rule AZURE_SECRET
{
    meta:
        description = "Azure Secret"
        provider = "azure"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $azure_storage_key = /AccountKey\s*=\s*[0-9A-Za-z+\/]{86}==/
        $azure_sas_token = /\bsig=[0-9A-Za-z%]{43,53}%3D/
        $azure_ad_secret = /\b[0-9A-Za-z_\-~.]{3}8Q~[0-9A-Za-z_\-~.]{34}\b/

    condition:
        any of them
}

rule HETZNER_SECRET
{
    meta:
        description = "Hetzner Cloud Token"
        provider = "hetzner"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        /*
            Hetzner Cloud -- 64 characters of mixed-case alphanumeric with no
            prefix of any kind. There is nothing in the token itself to match
            on, so the anchor has to be the assignment context, in the same
            style as $aws_secret_key. The 32-character form covers the DNS
            API, which issues shorter tokens under the same env var names.
        */
        $hetzner_token = /(hcloud|hetzner).{0,20}(token|key)['"]?[\s:=]{1,10}['"]?[0-9A-Za-z]{32,64}/ nocase

        /*
            The Terraform hcloud provider spells it as a bare `token` inside a
            provider block, so the word "hcloud" is on a different line and the
            context anchor above cannot see it. Matching a bare 64-character
            quoted value is the only option left, and the overwhelmingly common
            innocent form of that is a SHA-256 digest -- which $digest_64
            subtracts, within the token's own span.

            In YARA `^` is the start of the data, not of a line, so over a
            whole file `^` alone would only ever match line 1. `(^|\n)` keeps
            the token at the start of its line either way.
        */
        $hetzner_tf_token = /(^|\n)[ \t]*token[ \t]*=[ \t]*"[0-9A-Za-z]{64}"/ nocase
        $digest_64 = /\b[0-9a-f]{64}\b/

    condition:
        $hetzner_token
        or for any i in (1..#hetzner_tf_token) : (
            not $digest_64 in (@hetzner_tf_token[i] .. @hetzner_tf_token[i] + !hetzner_tf_token[i])
        )
}

rule DIGITALOCEAN_KEY_ID
{
    meta:
        description = "DigitalOcean Spaces Access Key ID"
        provider = "digitalocean"
        kind = "identifier"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $digitalocean_spaces_key = /\bDO00[0-9A-Z]{16}\b/

    condition:
        any of them
}

rule DIGITALOCEAN_SECRET
{
    meta:
        description = "DigitalOcean Token"
        provider = "digitalocean"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        // dop_ personal, doo_ OAuth, dor_ refresh
        $digitalocean_token = /\bdo[opr]_v1_[0-9a-f]{64}\b/

    condition:
        any of them
}

rule LINODE_SECRET
{
    meta:
        description = "Linode Token"
        provider = "linode"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        // Personal access tokens are 64 lowercase hex, which is
        // indistinguishable from a digest, so context only.
        $linode_token = /linode.{0,20}(token|key)['"]?[\s:=]{1,10}['"]?[0-9a-f]{64}/ nocase

    condition:
        any of them
}

rule SCALEWAY_KEY_ID
{
    meta:
        description = "Scaleway Access Key"
        provider = "scaleway"
        kind = "identifier"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $scaleway_access_key = /\bSCW[0-9A-Z]{17}\b/

    condition:
        any of them
}

rule SCALEWAY_SECRET
{
    meta:
        description = "Scaleway Secret Key"
        provider = "scaleway"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        // Secret keys are bare UUIDs, so context only.
        $scaleway_secret_key = /scw.{0,20}secret_?key['"]?[\s:=]{1,10}['"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/ nocase

    condition:
        any of them
}

rule CLOUDFLARE_SECRET
{
    meta:
        description = "Cloudflare Key"
        provider = "cloudflare"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        // The Origin CA key is the one Cloudflare credential with a
        // distinctive prefix. API tokens have none, so they need context.
        $cloudflare_origin_ca_key = /\bv1\.0-[0-9a-f]{24}-[0-9A-Za-z+\/=_\-]{100,}/
        $cloudflare_key = /cloudflare.{0,30}['"][0-9A-Za-z_\-]{37,40}['"]/ nocase

    condition:
        any of them
}

rule FLYIO_SECRET
{
    meta:
        description = "Fly.io Token"
        provider = "flyio"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        // macaroon tokens, and the legacy fo1_ access token
        $flyio_token = /\bFlyV1\s+fm[0-9][a-z]?_[0-9A-Za-z+\/=_\-]{30,}/
        $flyio_legacy_token = /\bfo1_[0-9A-Za-z_\-]{43,}/

    condition:
        any of them
}

/*
    ===================================================================
    Source control, packages and infrastructure tooling
    ===================================================================
*/

rule GITHUB_SECRET
{
    meta:
        description = "GitHub Token"
        provider = "github"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        // classic PAT, OAuth, user-to-server, server-to-server, refresh
        $github_token = /\bgh[pousr]_[0-9A-Za-z]{36,255}\b/
        $github_fine_grained_pat = /\bgithub_pat_[0-9A-Za-z]{22}_[0-9A-Za-z]{59}\b/
        // a 35-40 character quoted value near the word github
        $github_context = /github.{0,30}['"][0-9A-Za-z]{35,40}['"]/ nocase

    condition:
        any of them
}

rule GITLAB_SECRET
{
    meta:
        description = "GitLab Token"
        provider = "gitlab"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $gitlab_pat = /\bglpat-[0-9A-Za-z_\-]{20,}/
        $gitlab_other_token = /\bgl(dt|rt|soat|ptt|cbt|ft|imt)-[0-9A-Za-z_\-]{20,}/

    condition:
        any of them
}

rule NPM_SECRET
{
    meta:
        description = "npm Token"
        provider = "npm"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $npm_token = /\bnpm_[0-9A-Za-z]{36}\b/

    condition:
        any of them
}

rule PYPI_SECRET
{
    meta:
        description = "PyPI Token"
        provider = "pypi"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $pypi_token = /\bpypi-AgEIcHlwaS5vcmc[0-9A-Za-z_\-]{50,}/

    condition:
        any of them
}

rule RUBYGEMS_SECRET
{
    meta:
        description = "RubyGems Token"
        provider = "rubygems"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $rubygems_token = /\brubygems_[0-9a-f]{48}\b/

    condition:
        any of them
}

rule CRATES_IO_SECRET
{
    meta:
        description = "crates.io Token"
        provider = "crates_io"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $crates_io_token = /\bcio[0-9A-Za-z]{32}\b/

    condition:
        any of them
}

rule DOCKER_HUB_SECRET
{
    meta:
        description = "Docker Hub Token"
        provider = "docker_hub"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $docker_hub_pat = /\bdckr_pat_[0-9A-Za-z_\-]{27}\b/

    condition:
        any of them
}

rule TERRAFORM_CLOUD_SECRET
{
    meta:
        description = "Terraform Cloud Token"
        provider = "terraform_cloud"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $terraform_cloud_token = /\b[0-9A-Za-z]{14}\.atlasv1\.[0-9A-Za-z_\-]{60,}/

    condition:
        any of them
}

rule VAULT_SECRET
{
    meta:
        description = "HashiCorp Vault Token"
        provider = "vault"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.03"
        timestamp = "2026-12-17"

    strings:
        $vault_service_token = /\bhv[sb]\.[0-9A-Za-z_\-]{24,}/

    condition:
        any of them
}

/*
    ===================================================================
    AI providers
    ===================================================================
*/

rule ANTHROPIC_SECRET
{
    meta:
        description = "Anthropic API Key"
        provider = "anthropic"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $anthropic_key = /\bsk-ant-(api|admin)[0-9]{2}-[0-9A-Za-z_\-]{80,}/

    condition:
        any of them
}

rule OPENAI_SECRET
{
    meta:
        description = "OpenAI API Key"
        provider = "openai"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $openai_project_key = /\bsk-proj-[0-9A-Za-z_\-]{40,}/
        $openai_legacy_key = /\bsk-[0-9A-Za-z]{48}\b/

    condition:
        any of them
}

rule HUGGINGFACE_SECRET
{
    meta:
        description = "Hugging Face Token"
        provider = "huggingface"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $huggingface_token = /\bhf_[0-9A-Za-z]{34,}\b/

    condition:
        any of them
}

rule REPLICATE_SECRET
{
    meta:
        description = "Replicate Token"
        provider = "replicate"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $replicate_token = /\br8_[0-9A-Za-z]{37,}\b/

    condition:
        any of them
}

rule GROQ_SECRET
{
    meta:
        description = "Groq API Key"
        provider = "groq"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $groq_key = /\bgsk_[0-9A-Za-z]{52}\b/

    condition:
        any of them
}

rule PERPLEXITY_SECRET
{
    meta:
        description = "Perplexity API Key"
        provider = "perplexity"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $perplexity_key = /\bpplx-[0-9A-Za-z]{40,}\b/

    condition:
        any of them
}

/*
    ===================================================================
    Payments
    ===================================================================
*/

rule STRIPE_SECRET
{
    meta:
        description = "Stripe Secret Key"
        provider = "stripe"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        // Restricted and live secret keys, and webhook signing secrets.
        // pk_live_ (publishable) is deliberately excluded: it is public by design.
        $stripe_secret_key = /\b[sr]k_live_[0-9A-Za-z]{24,}/
        $stripe_webhook_secret = /\bwhsec_[0-9A-Za-z]{32,}/

    condition:
        any of them
}

rule SQUARE_SECRET
{
    meta:
        description = "Square Secret"
        provider = "square"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $square_access_token = /\bsq0atp-[0-9A-Za-z_\-]{22}\b/
        $square_oauth_secret = /\bsq0csp-[0-9A-Za-z_\-]{43}\b/

    condition:
        any of them
}

rule BRAINTREE_SECRET
{
    meta:
        description = "Braintree Access Token"
        provider = "braintree"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $braintree_access_token = /\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b/

    condition:
        any of them
}

rule SHOPIFY_SECRET
{
    meta:
        description = "Shopify Access Token"
        provider = "shopify"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $shopify_access_token = /\bshp(at|ca|pa|ss)_[0-9a-f]{32}\b/

    condition:
        any of them
}

/*
    ===================================================================
    Other services
    ===================================================================
*/

rule SLACK_SECRET
{
    meta:
        description = "Slack Token or Webhook"
        provider = "slack"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.04"
        timestamp = "2026-12-17"

    strings:
        $slack_token = /\bxox[pboas]-[0-9]{10,14}-[0-9]{10,14}-[0-9]{10,14}-[a-z0-9]{32}\b/
        $slack_webhook = /\bhttps:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]{8,12}\/B[a-zA-Z0-9_]{8,12}\/[a-zA-Z0-9_]{24}/

    condition:
        any of them
}

rule FACEBOOK_SECRET
{
    meta:
        description = "Facebook OAuth Secret"
        provider = "facebook"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.04"
        timestamp = "2026-12-17"

    strings:
        $facebook_oauth = /facebook.{0,30}['"][0-9a-f]{32}['"]/ nocase

    condition:
        any of them
}

rule TWITTER_SECRET
{
    meta:
        description = "Twitter OAuth Secret"
        provider = "twitter"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.04"
        timestamp = "2026-12-17"

    strings:
        $twitter_oauth = /twitter.{0,30}['"][0-9A-Za-z]{35,44}['"]/ nocase

    condition:
        any of them
}

rule HEROKU_SECRET
{
    meta:
        description = "Heroku API Key"
        provider = "heroku"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.04"
        timestamp = "2026-12-17"

    strings:
        $heroku_API_key = /heroku.{0,30}[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}/ nocase

    condition:
        any of them
}

rule SENDGRID_SECRET
{
    meta:
        description = "SendGrid API Key"
        provider = "sendgrid"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $sendgrid_key = /\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b/

    condition:
        any of them
}

/*
    A Twilio API key SID (SK...) names a key; the secret that goes with it
    is a separate, unprefixed value.
*/
rule TWILIO_KEY_ID
{
    meta:
        description = "Twilio API Key SID"
        provider = "twilio"
        kind = "identifier"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $twilio_api_key = /\bSK[0-9a-f]{32}\b/

    condition:
        any of them
}

rule MAILGUN_SECRET
{
    meta:
        description = "Mailgun API Key"
        provider = "mailgun"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $mailgun_key = /\bkey-[0-9a-f]{32}\b/

    condition:
        any of them
}

rule MAILCHIMP_SECRET
{
    meta:
        description = "Mailchimp API Key"
        provider = "mailchimp"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $mailchimp_key = /\b[0-9a-f]{32}-us[0-9]{1,2}\b/

    condition:
        any of them
}

rule NEW_RELIC_SECRET
{
    meta:
        description = "New Relic API Key"
        provider = "new_relic"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $new_relic_key = /\bNRAK-[0-9A-Z]{27}\b/

    condition:
        any of them
}

rule GRAFANA_SECRET
{
    meta:
        description = "Grafana Token"
        provider = "grafana"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $grafana_cloud_token = /\bglc_[0-9A-Za-z+\/=]{32,}/
        $grafana_service_account = /\bglsa_[0-9A-Za-z]{32}_[0-9a-f]{8}\b/

    condition:
        any of them
}

rule DOPPLER_SECRET
{
    meta:
        description = "Doppler Token"
        provider = "doppler"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $doppler_token = /\bdp\.(pt|st|sa|scim|audit)\.[0-9A-Za-z]{40,}/

    condition:
        any of them
}

rule POSTMAN_SECRET
{
    meta:
        description = "Postman API Key"
        provider = "postman"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $postman_key = /\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b/

    condition:
        any of them
}

rule LINEAR_SECRET
{
    meta:
        description = "Linear API Key"
        provider = "linear"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $linear_key = /\blin_api_[0-9A-Za-z]{40}\b/

    condition:
        any of them
}

rule TELEGRAM_SECRET
{
    meta:
        description = "Telegram Bot Token"
        provider = "telegram"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $telegram_bot_token = /\b[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}\b/

    condition:
        any of them
}

rule DISCORD_SECRET
{
    meta:
        description = "Discord Webhook"
        provider = "discord"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $discord_webhook = /\bhttps:\/\/discord(app)?\.com\/api\/webhooks\/[0-9]{17,20}\/[0-9A-Za-z_\-]{60,}/

    condition:
        any of them
}

rule SENTRY_SECRET
{
    meta:
        description = "Sentry DSN"
        provider = "sentry"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $sentry_dsn = /\bhttps:\/\/[0-9a-f]{32}(:[0-9a-f]{32})?@[0-9A-Za-z.\-]+\/[0-9]{1,10}\b/

    condition:
        any of them
}

rule DATADOG_SECRET
{
    meta:
        description = "Datadog API Key"
        provider = "datadog"
        kind = "secret"
        importance = "high"
        author = "Joocer"
        version = "0.02"
        timestamp = "2026-12-17"

    strings:
        $datadog_key = /(datadog|dd)_?api_?key['"]?[\s:=]{1,10}['"]?[0-9a-f]{32}\b/ nocase

    condition:
        any of them
}
