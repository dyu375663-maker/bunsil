# Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` must belong to an authenticated, email-verified user (`ownerId == request.auth.uid`).
2. Newly created `LostItem` records must always begin with `status == "보관중"` and server-generated `createdAt == request.time` and `updatedAt == request.time`.
3. State transitions are strictly one-way: `"보관중"` -> `"반환 완료"`. Once `"반환 완료"`, no further updates are permitted (terminal state lock).
4. During updates, only `status` and `updatedAt` may change; `itemName`, `category`, `foundLocation`, `ownerId`, and `createdAt` remain immutable.
5. All document IDs (`itemId`) and string fields enforce strict length bounds and character constraints.

## 2. The "Dirty Dozen" Attack Payloads
1. Unauthenticated create to `/lostItems/item1` -> PERMISSION_DENIED
2. Unverified email create (`email_verified: false`) -> PERMISSION_DENIED
3. Identity spoofing: create with `ownerId: "other-user"` -> PERMISSION_DENIED
4. Initial state bypass: create with `status: "반환 완료"` -> PERMISSION_DENIED
5. Client-forged timestamp: create with client `Date` not matching `request.time` -> PERMISSION_DENIED
6. Shadow field injection on create (`extraAdmin: true`) -> PERMISSION_DENIED
7. Oversized `itemName` (> 120 chars) or empty `foundLocation` -> PERMISSION_DENIED
8. Malformed document ID (`itemId` with spaces/slashes/150 chars) -> PERMISSION_DENIED
9. Cross-user read/list/update/delete (`ownerId != request.auth.uid`) -> PERMISSION_DENIED
10. State reversal: update `"반환 완료"` back to `"보관중"` -> PERMISSION_DENIED
11. Unauthorized field mutation on update (`itemName` changed alongside `status`) -> PERMISSION_DENIED
12. Unscoped list query without `where('ownerId', '==', uid)` -> PERMISSION_DENIED
