# IoT Lab – TLS Cipher Suite Analysis

This project provides tools to analyze and verify which TLS cipher suites are supported by devices (such as IP cameras or IoT devices) on a local network.

It helps you determine:

* Which cipher suites your client can offer
* Which cipher suites the target device actually accepts
* Whether the device is using modern or legacy encryption

---

# 🔄 Workflow Overview

Both approaches follow the same two-step process:

### Step 1 – Generate a Cipher List

Create a file called `output.txt` containing:

* A list of cipher suites to test
* (Optionally) the cipher selected during a normal handshake

### Step 2 – Verify Cipher Support

Run `verify_ciphers.py`, which:

* Reads cipher names from `output.txt`
* Tests each cipher suite individually
* Forces a TLS handshake using only one cipher at a time
* Prints whether the cipher is:

  * `ACCEPTED` → Handshake successful
  * `REJECTED` → Server refused it
  * `TIMEOUT` → No response from server
  * `SKIP` → Local OpenSSL rejected it

This process performs **active TLS cipher enumeration**.

---

# 🛰 Approach 1: Passive Capture (Requires Tshark)

Use this method if you want to observe the exact cipher negotiation during a real TLS handshake.

This approach captures network traffic and extracts the cipher suites directly from the Client Hello message.

---

## Step 1 – Capture TLS Traffic

Run:

```bash
python tls_capture.py <TARGET_IP>
```

What this does:

* Uses `tshark` to monitor network traffic
* Triggers a TLS handshake
* Extracts cipher suites offered in the Client Hello
* Saves them into `output.txt`

⚠️ Requirements:

* Wireshark / Tshark installed
* curl installed

---

## Step 2 – Verify Captured Ciphers

Run:

```bash
python verify_ciphers.py <TARGET_IP>
```

This will:

* Read cipher suites found in the capture
* Test each one individually
* Show which are accepted by the target device

---

# 🔎 Approach 2: Active Probing (No Tshark Required)

Use this method if:

* You don’t have Tshark installed
* You want to test all cipher suites supported by your local Python/OpenSSL environment

This is a pure Python approach using standard libraries.

---

## Step 1 – Generate Local Cipher List

Run:

```bash
python native_tls_test.py <TARGET_IP>
```

What this does:

* Uses Python's `ssl` library
* Retrieves all locally supported cipher suites (typically 140+)
* Saves them to `output.txt`

No external tools required.

---

## Step 2 – Verify Each Cipher

Run:

```bash
python verify_ciphers.py <TARGET_IP>
```

This will:

* Read the full cipher list from `output.txt`
* Attempt a TLS handshake with each cipher individually
* Print which ones the server accepts

This method gives a comprehensive view of the server’s supported encryption algorithms.

---

# 📦 Prerequisites

* Python 3.x
* Wireshark (tshark) – Required only for Approach 1
* curl – Required only for Approach 1

---
