# Network

## TLS trust (corporate proxies, `CHELA_CA_BUNDLE`)

chela verifies provider and tool servers with the operating system's trust store: the Keychain and MDM profiles on macOS, the distro CA store on Linux (where `SSL_CERT_FILE` and `SSL_CERT_DIR`, when set, replace the system store). If the system store cannot be read, chela falls back to its bundled Mozilla roots and prints one warning; if `SSL_CERT_FILE` or `SSL_CERT_DIR` is present (even empty) and the system store is unusable, it trusts no system certificate at all (no fallback) and says so.

`CHELA_CA_BUNDLE=/abs/path/ca.pem` adds the PEM certificates in that file to the trust. It is additive, read once at startup, and an empty value counts as unset. A bad file (missing, not PEM, no certificate, over 4 MiB, or a certificate the verifier rejects) prints `CHELA_CA_BUNDLE not used: <reason>` (never the path) and the whole file is ignored; it never widens trust. A child chela inherits the variable.

A certificate failure reads `http error: error sending request for url (...): untrusted TLS certificate (<class>) - a network proxy may be intercepting TLS; trust its root CA in the system store or set CHELA_CA_BUNDLE to a PEM file`. Other send failures now carry their cause after the same prefix.

chela เชื่อถือ CA ตาม trust store ของระบบปฏิบัติการ (Keychain/MDM บน macOS, CA store ของ distro บน Linux) ถ้าอ่าน store ไม่ได้จะใช้ root ที่แถมมาและเตือนหนึ่งบรรทัด
ตั้ง `CHELA_CA_BUNDLE=/path/ca.pem` เพื่อ **เพิ่ม** root จากไฟล์ PEM (อ่านครั้งเดียวตอนเริ่ม; ค่าว่าง = ไม่ตั้ง) ไฟล์ที่ใช้ไม่ได้จะถูกข้ามพร้อมข้อความ `CHELA_CA_BUNDLE not used: <เหตุผล>` โดยไม่ขยายความเชื่อถือ
เมื่อใบรับรองไม่น่าเชื่อถือ ข้อความจะขึ้นต้น `http error: error sending request` แล้วตามด้วย `untrusted TLS certificate (...)`

## Network proxy (environment variables only)

chela reaches a proxy only through environment variables, read by the HTTP client (reqwest) when a client is built: `HTTPS_PROXY` for `https://` URLs, `HTTP_PROXY` for `http://` URLs, `ALL_PROXY` for both when the specific one is unset, and `NO_PROXY` for hosts that skip the proxy (comma-separated names, domain suffixes and CIDR ranges, or `*`). The lowercase forms work too, and the uppercase one wins when both are set. While `REQUEST_METHOD` is set (a CGI environment) the HTTP client ignores all of these variables and connects directly. A proxy URL must be `http://` or `https://`; `socks5://` is not supported (the build has no SOCKS support). This holds for provider, `http_fetch` and MCP HTTP requests alike, and a child chela inherits the variables.

There is **no system proxy and no PAC**: chela does not read the macOS Network settings, the Windows internet options, `networksetup`, or a PAC/WPAD script. On a network that needs one, export the variables in the shell that starts chela, for example `HTTPS_PROXY=http://proxy.example:3128 NO_PROXY=localhost,127.0.0.1,.corp.example chela ...`. A proxy that intercepts TLS also needs its root CA trusted (see above). Two requests ignore the variables on purpose and connect directly: the Grok usage lookup and `x_search`.

chela อ่านค่า proxy จาก environment variable เท่านั้น: `HTTPS_PROXY` / `HTTP_PROXY` (และ `ALL_PROXY`) กับ `NO_PROXY` สำหรับโฮสต์ที่ไม่ผ่าน proxy (ตัวพิมพ์เล็กก็ใช้ได้) ไม่อ่าน system proxy ของ macOS/Windows และไม่รองรับ PAC; ถ้าเครือข่ายต้องใช้ proxy ให้ตั้งตัวแปรเองก่อนรัน chela
