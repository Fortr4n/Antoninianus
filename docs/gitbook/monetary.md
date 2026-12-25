# Monetary rulebook and clearing

## Design basis
A rules-based bearer claim on segregated eligible foreign currencies and precious metals, subject to legal approval. No discretionary trading, lending, leverage or yield marketing. Separate operating treasury and reserve trust; independent custodian, settlement bank, reserve authority and clearinghouse. Bankruptcy remoteness and enforceability require counsel.

Illustrative basket only: gold 25%, USD 20%, EUR 15%, CHF 10%, JPY 10%, GBP 5%, CNY 5%, silver 5%, SGD 5%. Open versus closed basket, fixing sources, rebalancing, fees, redemption minimums and jurisdiction remain open. Publish quantities, prices, timestamps, fallback rules and reserve attestations. Target 105% coverage, with 100% proposed minimum; stress-test market moves, liquidity, custodian failure and redemption runs. Coverage is not guaranteed merely by software.

## Digital relationship
Existing ANT is not represented as backed. Evaluate separate backed unit, replacement or unified backed ANT with separately funded network incentives. No migration, forced conversion or consensus change without approval and funded liabilities. Existing staking emissions cannot create unbacked redeemable claims.

## Invariants
Let M = physical outstanding + digital outstanding + any unsettled claims counted exactly once. Liability value L = M times published unit value. Eligible reserve value R must meet R >= rho L for authorized issuance; rho is the approved coverage ratio. Conversion conserves total liabilities; issuance requires confirmed eligible deposits; redemption extinguishes one claim only after recoverable settlement. Freeze new issuance on coverage failure; apply published recovery rules. Use exact integer/decimal balances, deterministic rounding, double-entry journals and independent reconciliation.

## Clearing and registry
Serial lifecycle: manufactured, enrolled, active, pending, redeemed or revoked; explicit exception and recovery states. Authenticate physical note independently from online status. Offline verification cannot guarantee redemption finality. Bank acceptance on collection basis until confirmed; signed two-way presentment/status synchronization, proposed four-hour intervals plus end-of-day reconciliation. Stale status reduces settlement confidence, not physical authenticity. No arbitrary scan cap. Duplicate presentments and implausible travel trigger review; prevent first-scan denial of service, expire pending holds safely, support damaged-note review and idempotent recovery. Destructive redemption under dual control; settlement in kind or fiat under approved rules. No double claims during physical/digital conversion. Minimize personal data and define retention, access and dispute rights.

## Legal gate
Obtain jurisdiction-specific opinions on private bearer instruments, currency restrictions, payments, banking, securities, AML/sanctions, consumer protection, tax and digital-asset rules including GENIUS Act applicability. No claim of exemption or legal tender status. Non-redeemable specimens only until authorized.