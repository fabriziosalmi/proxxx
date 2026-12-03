// @ts-expect-error: `medium-zoom` ships its own bundled types but
// vitepress's bundled tsconfig doesn't pick them up under SSR.
import mediumZoom from 'medium-zoom'
import { onMounted, watch, nextTick } from 'vue'
import { useRoute } from 'vitepress'
import DefaultTheme from 'vitepress/theme'
import './style.css'

// Click-to-zoom for the hero recording and article images, which are
// hard to read at their rendered size; VitePress has no lightbox. The
// navbar logo is left out. medium-zoom touches the DOM, so it starts in
// onMounted and binds again after each client-side navigation.
export default {
  ...DefaultTheme,
  setup() {
    const route = useRoute()
    const initZoom = () => {
      mediumZoom('.VPHero img, .vp-doc img', {
        // Backdrop matches the page background so the zoom feels
        // like the image inflating in place rather than a popup.
        background: 'var(--vp-c-bg)',
        // Generous margin so the zoomed image doesn't touch the
        // viewport edges on smaller windows.
        margin: 24,
      })
    }
    onMounted(() => {
      initZoom()
    })
    watch(
      () => route.path,
      () => nextTick(() => initZoom()),
    )
  },
}
