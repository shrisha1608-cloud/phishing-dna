/**
 * Bundled offline Public Suffix List (PSL) subset + registered-domain extractor.
 * Replaces Python tldextract with zero external dependencies or network fetches.
 */

const MULTI_PART_SUFFIXES = new Set([
  // UK
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "nhs.uk", "police.uk", "sch.uk", "ltd.uk", "plc.uk",
  // Australia
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
  // India
  "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in", "bank.in", "mil.in",
  // Japan
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp",
  // Brazil
  "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "art.br", "blog.br",
  // China / HK / TW / SG
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
  "com.hk", "org.hk", "net.hk", "gov.hk", "edu.hk",
  "com.tw", "org.tw", "net.tw", "gov.tw", "edu.tw",
  "com.sg", "org.sg", "net.sg", "gov.sg", "edu.sg",
  // Europe / Americas / Africa / Asia-Pacific
  "com.mx", "org.mx", "gob.mx", "edu.mx",
  "com.ar", "org.ar", "gob.ar", "edu.ar",
  "com.co", "org.co", "gov.co", "edu.co",
  "com.pe", "org.pe", "gob.pe", "edu.pe",
  "com.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr",
  "com.ua", "org.ua", "net.ua", "gov.ua", "edu.ua", "kiev.ua",
  "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl",
  "com.es", "nom.es", "org.es", "gob.es", "edu.es",
  "co.za", "org.za", "net.za", "gov.za", "ac.za", "edu.za",
  "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz", "school.nz",
  "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "re.kr",
  "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
  "co.il", "org.il", "gov.il", "ac.il", "net.il",
  "co.th", "or.th", "ac.th", "go.th", "in.th",
  "com.my", "org.my", "net.my", "gov.my", "edu.my",
  "com.ph", "org.ph", "net.ph", "gov.ph", "edu.ph",
  "com.vn", "org.vn", "net.vn", "gov.vn", "edu.vn",
  "com.pk", "org.pk", "net.pk", "gov.pk", "edu.pk",
  "com.bd", "org.bd", "net.bd", "gov.bd", "edu.bd",
  "com.sa", "org.sa", "net.sa", "gov.sa", "edu.sa",
  "com.eg", "org.eg", "net.eg", "gov.eg", "edu.eg",
  "com.ng", "org.ng", "net.ng", "gov.ng", "edu.ng",
  "co.ke", "or.ke", "ac.ke", "go.ke",
  "com.ru", "net.ru", "org.ru", "spb.ru", "msk.ru",
  "eu.org", "us.org", "uk.com", "de.com", "eu.com", "jpn.com",
  // Common private hosting suffixes in PSL
  "github.io", "gitlab.io", "pages.dev", "workers.dev", "web.app",
  "firebaseapp.com", "appspot.com", "azurewebsites.net", "cloudfront.net",
  "herokuapp.com", "netlify.app", "vercel.app", "blogspot.com", "wordpress.com",
  "s3.amazonaws.com", "compute.amazonaws.com"
]);

export function extractDomainParts(rawHost) {
  const host = String(rawHost || "").toLowerCase().trim().replace(/^\.+|\.+$/g, "");
  if (!host) return { subdomain: "", domain: "", suffix: "" };

  // Strip port if accidentally included
  const cleanHost = host.includes(":") && !host.startsWith("[") ? host.split(":")[0] : host;
  const labels = cleanHost.split(".").filter(Boolean);
  if (labels.length === 0) return { subdomain: "", domain: "", suffix: "" };
  if (labels.length === 1) return { subdomain: "", domain: labels[0], suffix: "" };

  // Check longest matching multi-part suffix (up to 3 labels)
  for (let len = Math.min(3, labels.length - 1); len >= 2; len--) {
    const candidate = labels.slice(-len).join(".");
    if (MULTI_PART_SUFFIXES.has(candidate)) {
      const domain = labels[labels.length - len - 1] || "";
      const subdomain = labels.slice(0, labels.length - len - 1).join(".");
      return { subdomain, domain, suffix: candidate };
    }
  }

  // Standard single-label TLD suffix
  const suffix = labels[labels.length - 1];
  const domain = labels[labels.length - 2];
  const subdomain = labels.slice(0, -2).join(".");
  return { subdomain, domain, suffix };
}

export function registeredDomain(host) {
  const { domain, suffix } = extractDomainParts(host);
  return [domain, suffix].filter(Boolean).join(".");
}
