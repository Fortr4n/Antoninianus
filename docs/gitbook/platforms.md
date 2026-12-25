# Enterprise hardware and platform portability

Tier 1 targets: IBM Z s390x, POWER (big and little endian where applicable), x86-64, AArch64. Tier 2 RISC-V; specialized FPGA, GPU and future ASIC. Tier status is a goal, requiring native CI, conformance and production qualification.

IBM z17 or LinuxONE Emperor 5 candidates for ledger, settlement, cryptography and institutional services; POWER10/11 for Fortran financial computation and databases. Commodity servers for nodes, APIs and development. OS targets: Linux on Z, z/OS, AIX, IBM i, RHEL, SUSE, FreeBSD, Windows Server, future OS/3 Astralis, Zephyr and bare metal. Native z/OS differs from Linux s390x; qualify compiler availability, especially Ada/SPARK and Fortran.

Mainframe integrations: CICS, IMS, Db2, MQ, Parallel Sysplex, GDPS, RACF, ICSF, Crypto Express, CPACF, z/VM, z/OS Connect, JCL and COBOL interoperability. No mandatory COBOL rewrite. Hardware decimal floating point where supported through qualified interfaces; binary128, fixed point, arbitrary precision, SIMD and FPGA backends. Canonical serialization, endian independence, ASCII/Unicode/EBCDIC conversion and identical monetary results across architectures.

HSMs, TPMs, secure elements, hardware entropy, timestamping, smart cards; dual control, threshold authorization, independent key ceremonies and separation of duties. No ordinary file storage of issuance keys. Platform directories for architectures, operating systems and accelerators; integrations/mainframe; hardware/readers, mint, fpga, secure-elements, reference-designs, silicon; tests for cross-architecture, endian, numerical equivalence, hardware conformance and mainframe integration.

Deployment: baseline commodity development; remote native Z/POWER access; closed-loop pilot with HSMs; institutional LinuxONE/Z pilot; redundant mainframes and POWER; geographically redundant processing; custom silicon only if economics justify. No hardware purchases approved.