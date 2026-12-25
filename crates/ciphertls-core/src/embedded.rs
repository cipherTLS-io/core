//! Compiled-in immutable OpenSSL corpus and reference-pack snapshots.
//!
//! Enables a standalone `ciphertls-core` binary on `PATH` (without a sibling `core` checkout)
//! to resolve verified offline documentation, option diffs, and check citations.

pub struct EmbeddedCorpusPage {
    pub page: &'static str,
    pub rel_file: &'static str,
    pub content: &'static str,
}

pub struct EmbeddedCorpusRelease {
    pub version: &'static str,
    pub source: &'static str,
    pub pages: &'static [EmbeddedCorpusPage],
}

pub const EMBEDDED_CORPUS: &[EmbeddedCorpusRelease] = &[
    EmbeddedCorpusRelease {
        version: "3.0",
        source: include_str!("../../../corpus/3.0/SOURCE"),
        pages: &[
            EmbeddedCorpusPage {
                page: "openssl-req",
                rel_file: "doc/man1/openssl-req.pod",
                content: include_str!("../../../corpus/3.0/doc/man1/openssl-req.pod"),
            },
            EmbeddedCorpusPage {
                page: "openssl-verification-options",
                rel_file: "doc/man1/openssl-verification-options.pod",
                content: include_str!(
                    "../../../corpus/3.0/doc/man1/openssl-verification-options.pod"
                ),
            },
            EmbeddedCorpusPage {
                page: "openssl-verify",
                rel_file: "doc/man1/openssl-verify.pod",
                content: include_str!("../../../corpus/3.0/doc/man1/openssl-verify.pod"),
            },
            EmbeddedCorpusPage {
                page: "openssl-x509",
                rel_file: "doc/man1/openssl-x509.pod",
                content: include_str!("../../../corpus/3.0/doc/man1/openssl-x509.pod"),
            },
        ],
    },
    EmbeddedCorpusRelease {
        version: "3.5",
        source: include_str!("../../../corpus/3.5/SOURCE"),
        pages: &[
            EmbeddedCorpusPage {
                page: "openssl-req",
                rel_file: "doc/man1/openssl-req.pod",
                content: include_str!("../../../corpus/3.5/doc/man1/openssl-req.pod"),
            },
            EmbeddedCorpusPage {
                page: "openssl-verification-options",
                rel_file: "doc/man1/openssl-verification-options.pod",
                content: include_str!(
                    "../../../corpus/3.5/doc/man1/openssl-verification-options.pod"
                ),
            },
            EmbeddedCorpusPage {
                page: "openssl-verify",
                rel_file: "doc/man1/openssl-verify.pod",
                content: include_str!("../../../corpus/3.5/doc/man1/openssl-verify.pod"),
            },
            EmbeddedCorpusPage {
                page: "openssl-x509",
                rel_file: "doc/man1/openssl-x509.pod",
                content: include_str!("../../../corpus/3.5/doc/man1/openssl-x509.pod"),
            },
        ],
    },
    EmbeddedCorpusRelease {
        version: "4.1",
        source: include_str!("../../../corpus/4.1/SOURCE"),
        pages: &[
            EmbeddedCorpusPage {
                page: "openssl-req",
                rel_file: "doc/man1/openssl-req.pod",
                content: include_str!("../../../corpus/4.1/doc/man1/openssl-req.pod"),
            },
            EmbeddedCorpusPage {
                page: "openssl-verification-options",
                rel_file: "doc/man1/openssl-verification-options.pod",
                content: include_str!(
                    "../../../corpus/4.1/doc/man1/openssl-verification-options.pod"
                ),
            },
            EmbeddedCorpusPage {
                page: "openssl-verify",
                rel_file: "doc/man1/openssl-verify.pod",
                content: include_str!("../../../corpus/4.1/doc/man1/openssl-verify.pod"),
            },
            EmbeddedCorpusPage {
                page: "openssl-x509",
                rel_file: "doc/man1/openssl-x509.pod",
                content: include_str!("../../../corpus/4.1/doc/man1/openssl-x509.pod"),
            },
        ],
    },
];

pub struct EmbeddedPackFile {
    pub name: &'static str,
    pub content: &'static str,
}

pub struct EmbeddedReferencePack {
    pub pack_id: &'static str,
    pub manifest: &'static str,
    pub files: &'static [EmbeddedPackFile],
}

pub const EMBEDDED_PACKS: &[EmbeddedReferencePack] = &[
    EmbeddedReferencePack {
        pack_id: "openssl-3.0.22",
        manifest: include_str!("../../../packs/reference/openssl-3.0.22/manifest.json"),
        files: &[
            EmbeddedPackFile {
                name: "openssl-x509.pod",
                content: include_str!("../../../packs/reference/openssl-3.0.22/openssl-x509.pod"),
            },
            EmbeddedPackFile {
                name: "openssl-verify.pod",
                content: include_str!("../../../packs/reference/openssl-3.0.22/openssl-verify.pod"),
            },
        ],
    },
    EmbeddedReferencePack {
        pack_id: "openssl-3.5.9",
        manifest: include_str!("../../../packs/reference/openssl-3.5.9/manifest.json"),
        files: &[
            EmbeddedPackFile {
                name: "openssl-x509.pod",
                content: include_str!("../../../packs/reference/openssl-3.5.9/openssl-x509.pod"),
            },
            EmbeddedPackFile {
                name: "openssl-verify.pod",
                content: include_str!("../../../packs/reference/openssl-3.5.9/openssl-verify.pod"),
            },
        ],
    },
    EmbeddedReferencePack {
        pack_id: "openssl-4.1.0",
        manifest: include_str!("../../../packs/reference/openssl-4.1.0/manifest.json"),
        files: &[EmbeddedPackFile {
            name: "openssl-x509.pod.in",
            content: include_str!("../../../packs/reference/openssl-4.1.0/openssl-x509.pod.in"),
        }],
    },
    EmbeddedReferencePack {
        pack_id: "openssl-4.1.1",
        manifest: include_str!("../../../packs/reference/openssl-4.1.1/manifest.json"),
        files: &[
            EmbeddedPackFile {
                name: "openssl-x509.pod.in",
                content: include_str!("../../../packs/reference/openssl-4.1.1/openssl-x509.pod.in"),
            },
            EmbeddedPackFile {
                name: "openssl-verify.pod",
                content: include_str!("../../../packs/reference/openssl-4.1.1/openssl-verify.pod"),
            },
        ],
    },
];

pub fn find_embedded_corpus(version: &str) -> Option<&'static EmbeddedCorpusRelease> {
    EMBEDDED_CORPUS.iter().find(|r| r.version == version)
}

pub fn find_embedded_pack(pack_id: &str) -> Option<&'static EmbeddedReferencePack> {
    EMBEDDED_PACKS.iter().find(|p| p.pack_id == pack_id)
}
