<script setup lang="ts">
import catalog from '#archive/index.json'

const props = defineProps<{ active?: string }>()
const folders = [...catalog].sort((a, b) => a.folder.localeCompare(b.folder))
const panel = ref<HTMLDetailsElement>()
const list = ref<HTMLElement>()
onMounted(() => {
  if (window.matchMedia('(max-width: 760px)').matches && panel.value) panel.value.open = false
  const current = list.value?.querySelector<HTMLElement>('[aria-current="page"]')
  if (current && list.value) list.value.scrollTop = current.offsetTop - 64
})
function followFile(event: MouseEvent) {
  if ((event.target as Element).closest('a') && window.matchMedia('(max-width: 760px)').matches && panel.value) {
    panel.value.open = false
  }
}
</script>

<template>
  <aside class="explorer">
    <details ref="panel" open>
      <summary class="explorer-head">
        <svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path d="M4 2v13h5M4 6h5"/><rect x="10" y="4" width="6" height="4"/><rect x="10" y="13" width="6" height="4"/></svg> File tree
      </summary>
      <nav ref="list" class="tree-scroll" aria-label="Writeup file tree" @click="followFile">
        <p class="tree-root">raijin-ctf-2026/</p>
        <ul>
          <li v-for="entry in folders" :key="entry.slug">
            <details :open="entry.slug === props.active">
              <summary :class="{ 'current-folder': entry.slug === active }">
                <span class="folder-icon" aria-hidden="true" />{{ entry.folder.trimEnd() }}/
              </summary>
              <ul class="branch">
                <li><NuxtLink :to="'/writeups/' + entry.slug" :aria-current="entry.slug === active ? 'page' : undefined" no-prefetch>
                  <span class="file-icon" aria-hidden="true" />README.md
                </NuxtLink></li>
              </ul>
              <FileBranch v-if="entry.files.length" :nodes="entry.files" :page="'/writeups/' + entry.slug" />
            </details>
          </li>
        </ul>
      </nav>
    </details>
  </aside>
</template>
