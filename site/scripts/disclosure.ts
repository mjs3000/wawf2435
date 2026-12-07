// These screenshots contain contact details or token-like text in the current source files.
export const withheldScreenshots = new Set([
  'raijin-gov/images/06-source-leak-p1.png',
  'raijin-gov/images/07-template-probe.png',
  'raijin-gov/images/08-html-probe.png',
  'second-order-shadows/images/landing.png',
  'village-connect/images/01-home.png',
  'village-connect/images/04-union-dump.png',
  'village-connect/images/07-profile-idor.png'
])

export function publicMarkdown(source: string, slug: string) {
  let text = source
    .replace(/[\w.+-]+@[\w.-]+\.[a-z]{2,}\b/gi, '[email withheld]')
    .replace(/\b(?:[\w-]+\.)+internal\b/gi, 'internal.example.invalid')
    .replace(/\beyJ[\w-]+\.[\w-]+\.[\w-]+\b/g, '[token withheld]')
    .replace(/-----BEGIN ([A-Z ]*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g, '[private key withheld]')

  if (slug === 'village-connect') {
    text = text.replace(/\b(?:[\w-]+\.)+online\b/gi, 'challenge.example.invalid')
  }
  if (slug === 'the-blue-seam') {
    text = text.replace(/\b(?:[\da-f]{2}:){5}[\da-f]{2}\b/gi, '[device address withheld]')
      .replace(/-?\b\d{1,3}\.\d{4,}\b/g, '[coordinate withheld]')
  }
  const assignments = /\b(?:live_key|source_key|password|passwd|api[_-]?key|access[_-]?token)["']?\s*[:=]\s*["']([^"'<>$\s]{4,})["']/gi
  for (const match of source.matchAll(assignments)) {
    text = text.replaceAll(match[1], '[credential withheld]')
  }
  return text
}
