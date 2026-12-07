import tailwind from '@tailwindcss/vite'
import { resolve } from 'node:path'
import { generated, prepareArchive } from './scripts/archive'

const archive = prepareArchive()

export default defineNuxtConfig({
  compatibilityDate: '2025-07-15',
  devtools: { enabled: false },
  css: ['~/assets/main.css'],
  alias: { '#archive': generated },
  app: {
    head: {
      htmlAttrs: { lang: 'en' },
      link: [{ rel: 'icon', href: '/star.svg', type: 'image/svg+xml' }],
      meta: [{ name: 'theme-color', content: '#fcfaf4' }]
    }
  },
  vite: {
    plugins: [tailwind(), {
      name: 'watch-writeups',
      configureServer(server) {
        let inputs = archive.inputs
        server.watcher.add([...inputs])
        server.watcher.on('change', file => {
          if (!inputs.has(file)) return
          inputs = prepareArchive().inputs
          server.watcher.add([...inputs])
        })
      }
    }]
  },
  nitro: {
    publicAssets: [{ dir: resolve(generated, 'media'), baseURL: '/media' }],
    prerender: { routes: archive.catalog.map(article => '/writeups/' + article.slug) }
  }
})
