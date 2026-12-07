<script setup lang="ts">
const creators = [
  { name: 'kuroshiro', url: 'https://kur0sh1r0.tech' },
  { name: 'drewbyte', url: 'https://iamdrewbyte.github.io' },
  { name: 'ruur', url: 'https://www.linkedin.com/in/leonelobina' },
  { name: 'caramellia', url: 'https://caramellia.site' },
  { name: 'zoroark', url: 'https://zor0ark.me' }
]
</script>

<template>
  <a class="skip" href="#main">Skip to content</a>
  <header class="masthead">
    <div class="mast-inner">
      <NuxtLink class="team-home" to="/" aria-label="Cyverdarian Aphanes, archive home">
        Cyverdarian Aphanes
      </NuxtLink>
      <img class="mast-panels" src="/art/character-strip.webp" width="1680" height="260"
        alt="Jolyne, Giorno, Josuke, Joseph, DIO, Bruno Bucciarati, and Rohan in seven manga panels.">
    </div>
  </header>
  <main id="main" class="wrap"><NuxtPage /></main>
  <footer id="credits" class="credits">
    <div class="wrap">
      <div class="credits-grid">
        <div><h2>Meet the creators</h2>
          <ul class="creator-links">
            <li v-for="creator in creators" :key="creator.name">
              <a :href="creator.url" target="_blank" rel="noopener noreferrer">{{ creator.name }}</a>
            </li>
          </ul>
        </div>
        <p>Thank you to the creators and sponsors who made Raijin CTF 2026 possible.</p>
      </div>
      <div class="colophon">
        <strong class="wordmark">RAIJIN</strong>
        <span>CTF<br>2026</span>
      </div>
      <div class="imprint"><span>Cyverdarian Aphanes</span><a href="#main">Back to top</a></div>
    </div>
  </footer>
</template>
