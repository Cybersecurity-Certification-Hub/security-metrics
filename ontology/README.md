# CertGraph Ontology

This repository contains the *CertGraph* ontology, which is described in OWL and stored as OWL/XML files.

## Requirements

* Protégé to view and edit the ontology. Protégé can be downloaded from [here](https://protege.stanford.edu/).

## Versioning
Our ontology follows a clear versioning strategy to ensure transparency and ease of use for users. The versioning strategy is based on the following principles:

* **Major Releases** Major releases are introduced when a breaking change occurs that makes the ontology incompatible with previous versions.
  * When a major release is made, the ontology is copied into a new folder named after the major version (e.g., `v1`, `v2`, `v3`).
  * Additionally, a Git tag in the form `vX.0.0` is created for the new major release to provide a clear reference point for users (e.g., `v2.0.0`).
* **Regular Releases** Periodic releases are made within the current major version to capture the latest stable state of the ontology. These releases serve as fixed snapshots of ongoing development and are tagged as `vX.Y.Z` (e.g., `v2.0.1`, `v2.1.0`).
* **No Minor Updates** Minor updates are not versioned separately. All updates are either part of regular releases within the current major version or introduced as part of the next major release if they include breaking changes.

The current major version is **v2**. Previous versions are retained in their respective folders (e.g., `v1`) but are no longer built by the CI.

This strategy ensures that users can rely on stable, tagged releases while maintaining access to previous, incompatible versions through separate folders.

We recommend reviewing the changelog before upgrading to a newer version to understand the changes introduced.

## Recommended workflow for viewing and developing the ontology

* Open ontology.owx to view the whole ontology.
* If only certain parts are to be viewed or edited, the respective owx can also be opened on its own.

Note: When opening the ontology, Protégé might display prompts to resolve imports between ontologies.

## Recommended workflow for instantiating the ontology

1. In Protégé, create a new ontology file.
2. Import core.owx using the Imported Ontologies view.
3. Import relevant extensions from the resource folder or all of them by importing resource.owx.
4. Created instances will be stored in the newly created ontology file.

## Ontology Overview
The CertGraph ontology models key concepts and relationships relevant to certificate and security management. It is modular and can be extended with additional domain-specific resources as needed.

### Security Features
The ontology covers the following security features, which are commonly referenced in security and compliance contexts:

| Security Feature   | Explanation                                                                                                    |
|--------------------|---------------------------------------------------------------------------------------------------------------|
| **Auditing**       | Ensures traceability and logging of activities to enable later reviews and analysis. Includes logs, event and access monitoring. |
| **Authenticity**   | Ensures that people, systems, or data are genuinely who or what they claim to be. Includes authentication, digital signatures, and certificates. |
| **Authorization**  | Controls and verifies which actions or access rights are granted to users or systems. Includes role-based access control, permissions, and access lists. |
| **Availability**   | Guarantees that systems and data are reliably accessible and usable at all times. Includes backups, redundancy, DDoS protection, and disaster recovery. |
| **Confidentiality**| Protects data from unauthorized access so that only authorized parties can view sensitive information. Includes encryption and access restrictions. |
| **Integrity**      | Ensures that data and systems remain correct and unaltered, and that any manipulations are detected. Includes checksums, hashes, and digital signatures. |
| **Reliability**    | Ensures the reliability and stability of systems and processes so that they function correctly even in case of errors or failures. Includes automatic updates, monitoring, and fault tolerance. |
