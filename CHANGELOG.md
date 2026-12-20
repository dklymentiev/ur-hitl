# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-20

- README: a "Paper" section with the DOI of the paper about the protocol, "Sealed Approvals: Human Confirmation for AI Agents Through an Untrusted Relay".
- This changelog: the entry 0.1.0 called itself the first public release; the repository became public with 0.2.0.

## [0.3.0] - 2026-12-19

The repository is now called **ur-hitl**, after the protocol: UR-HITL, Untrusted-Relay Human-in-the-Loop. The program keeps the name hitl. Files, commands, settings and every signed or stored format are unchanged, so callers, devices and pinned keys keep working.

### Added

- **Formal model** (`model/`). ProVerif models of the protocol with the service and the network as the attacker: secrecy of the content and the answer, indistinguishability of a "yes" from a "no", answers accepted exactly once, device sessions and the key statement chain, each with variants that remove one check.
- **The relay as the adversary** (`tests/relay.py`, `tests/relay.mjs`, `tests/literature.mjs`). Every value a lying service can change is changed in turn, for the caller and for the page; attacks from the literature; and the attacks that do succeed, shown as limits.
- **Mutation run** (`tests/mutation.py`, `tests/mutation_suite.sh`). Switches off each check of the caller library and the page, one at a time, and reports whether a test notices.
- Tests for checks the mutation run found untested: the review of an answered request, key statements, encodings.

### Changed

- The "no PRF" enrolment message names the real cause (a passkey store without PRF, such as the Bitwarden browser extension) and points to Windows Hello or Google Password Manager; it no longer claims Samsung Pass lacks PRF. Platform support in the specification carries the results of tests on real devices on 2026-12-18.
- The specification says that a full-page design signs every control it binds, shown or hidden.

## [0.2.1] - 2026-11-19

- README: a short "Why" section on what an approval row in a database does not prove, with a link to the article "An Approval Is Not a Database Row", and a table of what hitl guarantees and what it does not (the full lists stay in SECURITY.md).

## [0.2.0] - 2026-11-19

- Removed the Dictate control and browser speech-recognition access from decision forms: the button was not needed.
- Added an explicit signed Cancel action to every request, including requests whose answer schema did not list cancel.
- Shows the registered sender name above the document; caller ID, domain, reference, expiry and device policy remain in Technical information.
- Adds Close after signing and on answered links, and centers equal-sized confirmation buttons in a compact desktop container.
- Uses a restrained default visual theme for the service chrome; each caller still owns the content design.
- Lets the operator configure bounded outer-shell colors and a logo per registered caller, while request HTML stays isolated.
- Replaced the visible Technical information label with a compact, accessible information icon.
- Keeps the fixed confirmation bar to two icon-labelled actions, moves fallback choice lists into the scrolling page, and removes its mobile corner rounding.
- Softens shell dividers and control outlines, narrows the action bar, and replaces the solid gray disabled confirmation with a light, neutral state.
- Replaces the plain signed-answer page with a compact decision receipt and a clear next-request action; answered links use the same layout.

## [0.1.0] - 2026-10-03

First version. Early and unaudited: read SECURITY.md before relying on it. The repository became public on 2026-11-19, with 0.2.0.

### Added

- **Service.** A WSGI application under gunicorn with SQLite storage: request creation signed by the caller and checked before the body is read, encrypted content and large encrypted attachments, enrolment of passkeys with the PRF extension, a chain of key statements per recipient with epochs, answers confirmed by a device or by a device session and stored only sealed, a queue and an inbox for a live session.
- **Web client.** Decrypts and renders in the browser: text, HTML with its own styling, images, PDF, video, audio and files; buttons, form fields and a comment; caller-designed full pages. It checks what the service presents against the facts the caller sealed, and replays the recipient's key statement chain from the device's own anchor before signing a key change. Every client file is listed in a release manifest and loaded with Subresource Integrity.
- **Caller library and CLI** (`caller/hitl.py`): key pinning by chain replay and fingerprint, request creation under an id the caller mints, verification of every part of a signed answer by the caller's own record and clock, exactly-once consumption, `hold` when the service is unreachable.
- **MCP bridge** (`caller/mcp/`): `ask_human`, `list_recipients` and `check_human` for agents, with every outcome (answered, expired, rejected) handed to the deployment as a delivery file.
- **Review of an answered request.** A caller may allow it per request (`--review`, `allow_review`, `policy.review`): the recipient can open the link again and see the request with their signed answer, read-only.
- **Dictation.** A Dictate button beside free-text fields where the browser offers speech recognition. The page sends nothing; the browser's speech service hears the audio.
- **Configurable request life.** `HITL_MAX_TTL` on the service and `HITL_MCP_MAX_TTL_MINUTES` on the bridge; both default to 7 days.
- **Tools.** `release.py` builds and checks the client manifest and lets an operator sign it with a key of their own, `verify_deployment.py` compares what a deployment serves with a checkout, `prepublish.py` checks that a release carries nothing private.
- **Tests.** An end-to-end test with a virtual authenticator, including a service that lies to the page; a lying service against the caller library and hostile clients against the service, without a browser; and shared vectors (canonical JSON, signed objects, assertions, key statement chains) checked against the server, the caller and the web client.
