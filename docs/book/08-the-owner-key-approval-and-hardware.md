# Chapter 8: The owner key, approval and hardware


### 8.1 Why the owner key

The policy decides how strict verification is. Only the owner's key is trusted to sign a policy, and the verifier reads that key from its own configuration. Without the real key, the policy check protects nothing. The sample key in the repository is public, so it has no security value and is for development only.

Two different keys exist and should not be confused:
- The **policy owner key** signs the verifier's policy file.
- The **core signing keys** sign trust records and releases in parmana-core.

### 8.2 Maker-checker is not enforced

One key signs a policy, so the verifier does not know whether a second person reviewed it. The second custodian named in design question 1 is for recovery, not approval. Two options are open, and the owner has not chosen:
1. Two signatures: the verifier requires signatures from two different keys, a maker's and a checker's. Enforced in code. Needs a second key and a format change.
2. A process control: the maker prepares the payload, the checker reviews and signs on the token, and the approval is recorded in the decision register. Not enforced by software.

### 8.3 Why a hardware key

- The private key is generated on the token and never leaves it, so a copied file, a backup or a CI secret cannot sign.
- Signing usually needs a PIN and a touch, so malware cannot approve a policy alone.
- A signature from the token shows the holder approved it at that time.
- Only the public key is shared with verifiers.

Cost of the chosen cutover: tokens can be lost or fail, which is why a second token is held as the backup for the second custodian.

### 8.4 Getting the key

1. Choose a token that can sign Ed25519. The verifier accepts only Ed25519 for policy signatures. For YubiKey 5 series, Ed25519 on PIV needs firmware 5.7 or later ([Yubico 5.7 firmware notes](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/5.7-firmware-specifics.html)).
2. Buy two tokens: a primary and a backup.
3. Generate the key pair on the token. Only the public key leaves the device.
4. Export the public key as PEM (SPKI). Record the fingerprint, token serials, custodians and date in the decision register.
5. Replace the sample key (`config/README.md` gives the steps, including the tests and vectors that depend on the sample key).
6. Test the full path on a test policy: `payload`, token signs, `attach`, `check`.

### 8.5 Cost and form

- The YubiKey 5 NFC (USB-A) is US$58 on the [Yubico store](https://www.yubico.com/store/) (checked 2026-12-15, not checked live). Two tokens come to about US$116 before tax and shipping. A third-party tracker showed Amazon at US$94.60 on 2026-10-20 ([price history](https://pricehistory.app/p/yubico-yubikey-5-nfc-multi-factor-authentication-LuJCvFmb)).
- Physical size is 18 × 45 × 3.3 mm and about 3 g, with an IP68-rated body and no battery ([Yubico product page](https://www.yubico.com/ug/product/yubikey-5-series/yubikey-5-nfc)). The touch requirement for signing is not in those sources and is not confirmed.

Status: none of these steps has been carried out. No owner key has been generated and no token has been bought or tested.
