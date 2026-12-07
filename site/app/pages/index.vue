<script setup lang="ts">
import catalog from '#archive/index.json'

useArchiveMeta(
  'Cyverdarian Aphanes · Raijin CTF 2026',
  'Explore the team’s ' + catalog.length + ' challenge writeups from Raijin CTF 2026, with field notes, screenshots, and lessons learned.',
  'website'
)
const search = ref('')
const category = ref('')
const categories = [...new Set(catalog.map(entry => entry.category))].sort()
const filtered = computed(() => catalog.filter(entry =>
  (!category.value || entry.category === category.value) &&
  entry.title.toLowerCase().includes(search.value.trim().toLowerCase())
))
</script>

<template>
  <div>
    <section class="cover" aria-labelledby="cover-title">
      <div class="cover-copy">
        <h1 id="cover-title">Bizarre<br><em>Writeups</em></h1>
      </div>
      <div class="cover-art">
        <img src="/stardust.webp" width="1200" height="800" fetchpriority="high" alt="Jotaro tips his cap with Star Platinum behind him.">
      </div>
    </section>
    <div id="archive" class="workspace">
      <FileExplorer />
      <section class="catalog" aria-labelledby="archive-title">
        <header class="section-title">
          <h2 id="archive-title">Writeup index</h2>
          <span aria-live="polite">{{ filtered.length }} of {{ catalog.length }}</span>
        </header>
        <div class="filters">
          <label class="searchbox">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="10" cy="10" r="6.5"/><path d="m15 15 6 6"/></svg>
            <input v-model="search" type="search" placeholder="Search writeups" aria-label="Search writeups">
          </label>
          <label class="selectbox">
            <select v-model="category" aria-label="Filter by category">
              <option value="">All categories</option>
              <option v-for="item in categories" :key="item" :value="item">{{ item }}</option>
            </select>
          </label>
        </div>
        <div v-if="filtered.length">
          <div class="list-head row-grid" aria-hidden="true"><span>Challenge</span><span>Category</span><span>Points</span></div>
          <ul class="entries">
            <li v-for="item in filtered" :key="item.slug">
              <NuxtLink :to="'/writeups/' + item.slug" class="entry row-grid">
                <span class="entry-name">{{ item.title }}</span>
                <span class="category">{{ item.category }}</span>
                <span class="points">{{ item.points || '—' }}</span>
              </NuxtLink>
            </li>
          </ul>
        </div>
        <div v-else class="empty"><h3>No matching writeups</h3><button @click="search = ''; category = ''">Clear filters</button></div>
      </section>
    </div>
  </div>
</template>
