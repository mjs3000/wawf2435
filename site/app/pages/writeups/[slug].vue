<script setup lang="ts">
import catalog from '#archive/index.json'
import { contributors, team } from '../../../shared/team'

definePageMeta({ key: route => route.path })
const route = useRoute()
const entry = catalog.find(item => item.slug === route.params.slug)
if (!entry) throw createError({ statusCode: 404, statusMessage: 'Writeup not found' })

type Article = { html: string, flags: string[], headings: { id: string, text: string }[] }
const documents = import.meta.glob<{ default: Article }>('../../../.generated/articles/*.json')
const article = (await documents['../../../.generated/articles/' + entry.slug + '.json']!()).default
const prose = ref<HTMLElement>()

function followReference() {
  prose.value?.querySelector('[data-current-file]')?.removeAttribute('data-current-file')
  if (!route.hash) return
  const target = document.getElementById(route.hash.slice(1))
  if (!target || !prose.value?.contains(target)) return
  if (/^#file-ref-\d+$/.test(route.hash)) target.setAttribute('data-current-file', '')
  target.scrollIntoView({ block: 'start' })
}

function toggleFlag(event: MouseEvent) {
  const button = (event.target as Element).closest<HTMLButtonElement>('.flag-spoiler, .flag-mask')
  if (!button) return
  const reveal = button.getAttribute('aria-expanded') !== 'true'
  button.setAttribute('aria-expanded', String(reveal))
  button.setAttribute('aria-label', reveal ? 'Hide flag' : 'Reveal flag')
  if (button.dataset.flag !== undefined) {
    button.textContent = reveal ? article.flags[Number(button.dataset.flag)] : 'Reveal flag'
  }
}

onMounted(followReference)
watch(() => route.hash, followReference, { flush: 'post' })
useSeoMeta({
  title: entry.title + ' (' + entry.category + ') · Raijin Archive',
  description: entry.category + ' challenge writeup from Raijin CTF 2026 by ' + team + '.'
})
</script>

<template>
  <div class="workspace reader-workspace">
    <FileExplorer :active="entry.slug" />
    <article class="reader">
      <NuxtLink class="back" to="/#archive">Writeup index</NuxtLink>
      <span class="breadcrumb"> / {{ entry.folder.trimEnd() }} / README.md</span>
      <header class="article-head">
        <div class="article-heading">
          <h1>{{ entry.title }} <span class="title-category">({{ entry.category }})</span></h1>
          <p class="article-credit"><strong>{{ team }}</strong><br>{{ contributors.join(', ') }}</p>
          <p class="article-meta"><template v-if="entry.points">{{ entry.points }} pts · </template>Difficulty {{ entry.difficulty || 'unlisted' }}</p>
        </div>
        <div class="portrait" :style="{ backgroundPositionX: ['0%', '50%', '100%'][catalog.indexOf(entry) % 3] }" aria-hidden="true" />
      </header>
      <details v-if="article.headings.length" class="toc">
        <summary>On this page</summary>
        <ol><li v-for="heading in article.headings" :key="heading.id"><a :href="'#' + heading.id">{{ heading.text }}</a></li></ol>
      </details>
      <div ref="prose" class="prose" @click="toggleFlag" v-html="article.html" />
    </article>
  </div>
</template>
