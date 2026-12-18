// Canonical JSON identical to the node's json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True).
// Accepts null, boolean, BigInt, safe integers, string, arrays and plain objects. Any divergence changes the txid.

function str(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s[i], code = s.charCodeAt(i);
    if (c === '"') out += '\\"';
    else if (c === "\\") out += "\\\\";
    else if (c === "\n") out += "\\n";
    else if (c === "\r") out += "\\r";
    else if (c === "\t") out += "\\t";
    else if (c === "\b") out += "\\b";
    else if (c === "\f") out += "\\f";
    else if (code < 0x20 || code > 0x7e) out += "\\u" + code.toString(16).padStart(4, "0");
    else out += c;
  }
  return out + '"';
}

export function canonicalJson(v) {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean": return v ? "true" : "false";
    case "bigint": return v.toString();
    case "number":
      if (!Number.isSafeInteger(v)) throw new Error("only integers are allowed");
      return String(v);
    case "string": return str(v);
    case "object":
      if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
      return "{" + Object.keys(v).sort().map((k) => str(k) + ":" + canonicalJson(v[k])).join(",") + "}";
    default: throw new Error("unsupported type: " + typeof v);
  }
}
