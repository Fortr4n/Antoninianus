# Engineering architecture

## Existing baseline
README describes v4.0.0, Denarius-derived hybrid Tribus PoW/PoS, 10 million ANT, 30-second blocks, 6% annual staking, 10 confirmations, 30-block maturity, 8-hour minimum stake age, P2P 33369/RPC 32369; Fortuna stakes, NVS, stealth addresses, ring signatures, Tor, encrypted messaging, multisig, atomic swaps, BIP39 type 116, timestamping and IPFS Jupiter. C++/Qt5/qmake, Berkeley DB, Boost and OpenSSL 3.x. These are README claims, not audited behavior. Preserve history and consensus; baseline tests before modernization.

## Language doctrine
C23 and C++23 primary systems languages, C++26 when qualified; Ada 2022/SPARK for high-assurance operations; Fortran 2023 first-class general-purpose production language, including standalone financial services, reserve valuation, netting, reconciliation, exchange, accounting, analytics and numerical infrastructure. SQL for transactional storage; Kotlin and Swift native mobile; assembly only justified. Rust/Python exception-only with ADR; no default first-party production services in either. Stable C ABI and ISO_C_BINDING; explicit ownership and error contracts.

SPARK monetary kernel verifies issuance, redemption, conversion, reserve rules and state transitions. Proofs depend on trusted inputs, persistence and operational controls. Fortran supports binary128 where qualified, decimal libraries, fixed-point and arbitrary precision. Binary floating point is not exact decimal. Use GMP, MPFR, libmpdec, libquadmath where supported; BLAS/LAPACK, Eigen, OpenMP, MPI, coarrays as justified. Define rounding, overflow, precision, error bounds and cross-platform reference vectors. Never silently downgrade precision.

## Modular monorepo
Proposed directories:
- programs/core (blockchain, consensus, cryptography, networking, storage, RPC)
- programs/monetary (kernel, issuance, redemption, conversion, accounting, policy)
- programs/reserve (basket, valuation, custody, reconciliation, liquidity, attestations)
- programs/clearing (settlement, bank integration, collection, disputes)
- programs/registry (serials, enrollment, lifecycle, sync, audit)
- programs/physical, mint, verify, wallet, pay, connect, governance
- programs/numerical (fixed point, decimal, binary128, arbitrary precision, interval arithmetic, valuation, exchange, netting, optimization, parallel, verification)
- libraries/{c,cpp,ada,spark,fortran,cryptography,protocol-types}
- sdk/{c,cpp,kotlin,swift,dotnet,specifications,conformance,examples}
- protocols/{blockchain,physical-authentication,issuance,redemption,clearing,synchronization,interoperability}
- hardware, platforms, integrations, research, standards, security, legal, verification, tests, simulations, infrastructure, tools, toolchains, partnerships, docs, legacy.

Each program has independent build, tests, benchmarks, docs, ownership, version, changelog, SBOM and release artifacts. Path-aware CI, CODEOWNERS, protected branches, dependency graph. Example tags core/v4.1.0, monetary/v0.1.0, clearing/v0.1.0, registry/v0.1.0, physical/v0.1.0, verify-firmware/v0.1.0, wallet/v4.1.0, antoninianus/v5.0.0 (illustrative).

## Toolchain and assurance
CMake superbuild/Ninja, Conan 2 or controlled vendoring, GCC/Clang/MSVC, GNAT/GNATprove/GPRbuild, GFortran/Flang/ifx/NAG; Qt6, PostgreSQL, SQLite, Protobuf/gRPC C++, ISO 20022. GoogleTest/Catch2, Google Benchmark, Clang-Tidy, Coverity, CodeQL, ASan/UBSan/MSan/TSan, libFuzzer/AFL++, CBMC, Frama-C, TLA+, Lean4, Why3, Alt-Ergo, Z3, cvc5. KiCad/FreeCAD, Doxygen/GitBook. Qualify dependencies and licensing; reproducible signed builds, SBOM, threat models, least privilege, independent audits, incident response and disaster recovery.

Standards targets: MISRA C:2023, MISRA C++:2023, SEI CERT, ISO/IEC 25010, ISO/IEC/IEEE 12207 and 42010, ISO/IEC 27001 and 15408, FIPS 140-3 where applicable, NIST SSDF, ISO 22301, ISO 20022, CPMI-IOSCO PFMI as benchmark. No certification claimed.

## Migration
Baseline tag and audit; establish golden consensus vectors; modernize C/C++ and crypto dependencies; migrate qmake to CMake and Qt5 to Qt6 in isolated changes; harden memory safety; reorganize paths preserving history; qualify Ada/SPARK and Fortran; add monetary kernel, reserve, clearing, registry and physical interfaces. No protocol change hidden inside refactoring. Document every public interface, function contract, diagram, mathematical rule, glossary, ADR, test evidence and release gate.