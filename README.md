Here’s a clean README for your **Attestation & Reputation Network** contract without icons:

---

# Attestation & Reputation Network

A Clarity smart contract for managing weighted attestations with schema definitions, issuer permissions, and revocation capabilities.
This system enables trusted entities (issuers) to create, update, and revoke attestations on subjects, using defined scoring ranges and metadata.

## Features

* **Issuer Management** – Admin can register trusted attestors with tiered trust levels.
* **Schema Management** – Define scoring schemas with maximum score limits and descriptions.
* **Weighted Attestations** – Attestations include a numeric score, metadata URI, and content hash.
* **Revocation Support** – Issuers can revoke previously issued attestations.
* **Validation Checks** – Enforces valid principals, score ranges, and input lengths.

## Data Structures

* **Issuers**

  * `name` – Display name of the attestor (max 80 chars)
  * `tier` – Trust tier (1–3)
  * `is-active` – Active status
  * `added-at` – Block height when added

* **Schemas**

  * `name` – Schema name (max 64 chars)
  * `description` – Schema description (max 160 chars)
  * `range-max` – Maximum allowable score

* **Attestations**

  * `score` – Score value
  * `uri` – Metadata reference (max 120 chars)
  * `hash` – Content hash (max 64 chars)
  * `issued-at` – Block height when issued
  * `revoked` – Revocation status

## Public Functions

* **Admin Only**

  * `add-issuer(issuer, name, tier)` – Registers a new attestor.
  * `add-schema(name, description, range-max)` – Adds a new scoring schema.

* **Issuers**

  * `issue-attestation(subject, schema-id, score, uri, hash)` – Issues a new attestation.
  * `revoke-attestation(subject, schema-id)` – Revokes an existing attestation.

* **Read-Only**

  * `get-attestation(subject, issuer, schema-id)` – Retrieves attestation details.

## Error Codes

* `u200` – Unauthorized
* `u201` – Invalid input
* `u202` – Not found
* `u203` – Duplicate entry

## Usage Flow

1. **Admin registers issuers** with a name and tier.
2. **Admin defines schemas** with a scoring range.
3. **Issuers issue attestations** to subjects under a schema.
4. **Issuers can revoke** attestations if needed.
5. **Anyone can query** attestations for verification.
