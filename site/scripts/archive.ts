import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { contributors, team } from '../shared/team'
import type { FileNode } from '../shared/tree'
import { dirname, extname, relative, resolve, sep } from 'node:path'

import { flagRegions } from './flag-regions'
import { publicMarkdown, withheldScreenshots } from './disclosure'

export const root = resolve(import.meta.dir, '../..')
export const generated = resolve(root, 'site/.generated')

export function prepareArchive() {
  const indexFile = resolve(root, 'README.md')
  const inputs = new Set([indexFile])
  const index = readFileSync(indexFile, 'utf8')
  const entries = [...index.matchAll(/^- \[([^\]]+)\]\(([^/]+)\/README\.md\)$/gm)]
  const articles = entries.map(([, title, encodedFolder]) => {
    const folder = decodeURIComponent(encodedFolder)
    const slug = title.toLowerCase().replace(/['’]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/-$/, '')
    return { title, slug, folder }
  })
  const slugs = new Set<string>()

  mkdirSync(resolve(generated, 'articles'), { recursive: true })
  mkdirSync(resolve(generated, 'media'), { recursive: true })
  const outputs = new Set<string>()
  const catalog = articles.flatMap(({ title, slug, folder }) => {
    const directory = realpathSync(resolve(root, folder))
    if (dirname(directory) !== root) throw new Error('Invalid challenge directory')
    const file = resolve(directory, 'README.md')
    inputs.add(file)
    const source = readFileSync(file, 'utf8')
    const author = source.match(/^Author \/ Team:[ \t]*([^\r\n]+)/im)?.[1].trim().toLowerCase()
    if (author !== 'niggæ' && author !== 'nigge') return []
    if (!slug || slugs.has(slug)) throw new Error('Each included writeup needs a unique URL: ' + title)
    slugs.add(slug)
    const category = source.match(/^Category:\s*([^\n]+)/im)?.[1].trim().toLowerCase() || 'Unspecified'
    const points = source.match(/^Points:\s*(\d+)/im)?.[1]
    const reportedDifficulty = source.match(/^Difficulty:[ \t]*([^\r\n]+)/im)?.[1].trim()
    const difficulty = reportedDifficulty && reportedDifficulty !== '[not shown]' && reportedDifficulty.toLowerCase() !== 'grey-box'
      ? reportedDifficulty : undefined
    const flags: string[] = []
    const body = publicMarkdown(source, slug)
      .replace(/^Author \/ Team:[^\r\n]*/im, 'Contributors: ' + contributors.join(', ') + ' · ' + team + '  ')
      .replace(/\b(?:RAIJIN|RAJIN|flag)[{\[][^{}\r\n]{1,400}?[}\]]/gi, value => {
        let index = flags.indexOf(value)
        if (index < 0) index = flags.push(value) - 1
        return 'RAIJINSPOILERITEM' + index + 'END'
      })
      .replace(/^# [^\n]*\n/, '')
    const html = Bun.markdown.html(body, { noHtmlBlocks: true, noHtmlSpans: true, headings: { ids: true } })
    const headings: { id: string, text: string }[] = []
    const files: FileNode[] = []
    const anchors = new Map<string, string>()
    function recordFile(local: string, element: { setAttribute(name: string, value: string): unknown }) {
      if (anchors.has(local) || local === 'README.md') return
      const anchor = 'file-ref-' + (anchors.size + 1)
      anchors.set(local, anchor)
      element.setAttribute('id', anchor)
      let branch = files
      const parts = local.split(sep)
      const name = parts.pop()!
      for (const part of parts) {
        let folder = branch.find(node => node.name === part && node.children)
        if (!folder) {
          folder = { name: part, children: [] }
          branch.push(folder)
        }
        branch = folder.children!
      }
      branch.push({ name, anchor })
    }
    const rewritten = new HTMLRewriter()
      .on('img[src]', { element(el) {
        const src = el.getAttribute('src')!
        if (/^https?:\/\//i.test(src)) {
          el.replace('External image omitted from this archive.')
          return
        }
        const path = decodeURIComponent(src)
        const file = realpathSync(resolve(directory, path))
        if (!file.startsWith(directory + sep) || !/^\.(png|jpe?g|gif|webp|avif|svg)$/i.test(extname(file))) {
          throw new Error('Invalid writeup image: ' + src)
        }
        const local = file.slice(directory.length + 1)
        recordFile(local, el)
        inputs.add(file)
        if (withheldScreenshots.has(slug + '/' + local)) {
          const anchor = el.getAttribute('id')
          const id = anchor ? ' id="' + anchor + '"' : ''
          el.replace('<span' + id + '>Screenshot withheld for privacy.</span>', { html: true })
          return
        }
        const destination = resolve(generated, 'media', slug, local)
        mkdirSync(dirname(destination), { recursive: true })
        outputs.add(destination)
        copyFileSync(file, destination)
        el.setAttribute('src', '/media/' + [slug, ...local.split(sep)].map(encodeURIComponent).join('/'))
        el.setAttribute('loading', 'lazy')
        const masks = flagRegions[slug + '/' + local]
        if (masks) {
          el.before('<span class="flag-frame">', { html: true })
          const buttons = masks.map(([x, y, width, height]) =>
            '<button class="flag-mask" type="button" aria-label="Reveal flag" aria-expanded="false" title="Reveal flag" ' +
            'style="left:' + x + '%;top:' + y + '%;width:' + width + '%;height:' + height + '%"></button>'
          )
          el.after(buttons.join('') + '</span>', { html: true })
        }
      } })
      .on('a[href]', { element(el) {
        const href = el.getAttribute('href')!
        if (href.startsWith('#')) return
        if (/^https?:\/\//i.test(href)) {
          const url = new URL(href)
          if (url.hostname.endsWith('.invalid') || url.username || url.password) el.removeAttribute('href')
          return
        }
        // Keep filenames and in-article tree destinations. Raw challenge files are unreviewed.
        el.removeAttribute('href')
        if (/^[a-z][a-z\d+.-]*:|^\/\//i.test(href)) return
        const path = resolve(directory, decodeURIComponent(href.split(/[?#]/)[0]))
        if (existsSync(path) && realpathSync(path).startsWith(directory + sep)) {
          recordFile(relative(directory, realpathSync(path)), el)
        }
      } })
      .on('h2[id]', {
        element(el) { headings.push({ id: el.getAttribute('id')!, text: '' }) },
        text(chunk) { headings[headings.length - 1].text += chunk.text }
      })
      .onDocument({ text(chunk) {
        if (!chunk.text.includes('RAIJINSPOILERITEM')) return
        chunk.replace(chunk.text.replace(/RAIJINSPOILERITEM(\d+)END/g, (_, index) =>
          '<button type="button" class="flag-spoiler" data-flag="' + index + '" aria-expanded="false">Reveal flag</button>'
        ), { html: true })
      } }).transform(html)
    const output = resolve(generated, 'articles', slug + '.json')
    outputs.add(output)
    writeFileSync(output, JSON.stringify({ html: rewritten, headings, flags }))
    return [{ title, slug, folder, category, difficulty, points, author, files }]
  })
  for (const name of ['articles', 'media']) {
    const base = resolve(generated, name)
    for (const file of readdirSync(base, { recursive: true, withFileTypes: true })) {
      const path = resolve(file.parentPath, file.name)
      if (file.isFile() && !outputs.has(path)) rmSync(path)
    }
  }
  writeFileSync(resolve(generated, 'index.json'), JSON.stringify(catalog))
  return { catalog, inputs }
}
