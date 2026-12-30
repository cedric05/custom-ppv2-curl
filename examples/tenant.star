# Example ppcurl script (Starlark, a small Python dialect).
#   ppcurl http://127.0.0.1:8080/api --script examples/tenant.star --script-arg tenant=acme
#
# In scope: ppv2, request, args (dicts) plus helpers; see README "Scripting".

tenant = args.get("tenant", "default")

# Pretend the client comes from a deterministic per-tenant address.
n = crc32c(tenant) % 250 + 1
set_source("10.20.30.%d" % n, 40000 + n)
ppv2["dst_port"] = 443

# Custom TLVs (0xE0..0xEF are reserved for application use).
add_tlv(0xE0, tenant)                    # text value
add_tlv(0xE1, u64_be(now_unix()))        # 8-byte big-endian timestamp
add_tlv("authority", "api.example.com")  # well-known types by name
ppv2["crc32c"] = True                    # append PP2_TYPE_CRC32C

# HTTP method, headers and payload derived from the PROXY values.
set_method("POST")
set_header("X-Tenant", tenant)
set_header("X-Original-Client", "%s:%d" % (ppv2["src_ip"], ppv2["src_port"]))
set_header("Authorization", "Basic " + base64_encode("user:" + env("PPCURL_PASS", "secret")))
set_json({"tenant": tenant, "client": ppv2["src_ip"]})

# Optional: called after the response arrives (print goes to stderr).
def on_response(resp):
    print("status=%d content-type=%s bytes=%d" % (
        resp["status"],
        resp["headers"].get("content-type", "-"),
        len(resp["body_bytes"]),
    ))
