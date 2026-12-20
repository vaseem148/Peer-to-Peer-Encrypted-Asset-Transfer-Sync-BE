"""The Qanat protocol and a client for it.

Everything that is secret happens in this package, on the device of a person: the server in `app/`
imports only what it needs to check signatures (`keys`) and to keep the key log (`merkle`). The web
app speaks the same protocol in TypeScript; `vectors.json` holds both to the same bytes.
"""
