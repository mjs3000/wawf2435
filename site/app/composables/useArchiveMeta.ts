import { team } from '../../shared/team'

const origin = 'https://cyverdarian-aphanes.vercel.app'
const image = origin + '/art/cyverdarian-aphanes-card.jpg'

export function useArchiveMeta(title: string, description: string, type: 'website' | 'article') {
  const url = new URL(useRoute().path, origin).href
  const alt = 'Cyverdarian Aphanes, Raijin CTF 2026. Jotaro and Star Platinum in a manga panel.'

  useSeoMeta({
    title, description,
    ogType: type, ogSiteName: team, ogTitle: title, ogDescription: description, ogUrl: url,
    ogImage: image, ogImageWidth: 1200, ogImageHeight: 630, ogImageType: 'image/jpeg', ogImageAlt: alt,
    twitterCard: 'summary_large_image', twitterTitle: title, twitterDescription: description,
    twitterImage: image, twitterImageAlt: alt
  })
  useHead({ link: [{ rel: 'canonical', href: url }] })
}
