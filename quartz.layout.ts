import { PageLayout, SharedLayout } from "./quartz/cfg"
import * as Component from "./quartz/components"

const isHome = (page: { fileData: { slug?: string } }) => page.fileData.slug === "index"

// components shared across all pages: the card on the left, then the tabs of the panel
export const sharedPageComponents: SharedLayout = {
  head: Component.Head(),
  header: [Component.ProfileCard(), Component.TopBar()],
  afterBody: [
    Component.ConditionalRender({ component: Component.HomeWork(), condition: isHome }),
    Component.ConditionalRender({
      component: Component.WriteUps(),
      condition: (page) => page.fileData.slug === "Write-ups",
    }),
    Component.RelatedPosts(),
  ],
  footer: Component.Footer(),
}

// components for pages that display a single page (e.g. a single note)
export const defaultContentPageLayout: PageLayout = {
  beforeBody: [
    Component.ConditionalRender({
      component: Component.PageIntro(),
      condition: (page) => !isHome(page),
    }),
  ],
  left: [],
  right: [
    Component.ConditionalRender({
      component: Component.TableOfContents(),
      condition: (page) => !isHome(page),
    }),
  ],
}

// components for pages that display lists of pages  (e.g. tags or folders)
export const defaultListPageLayout: PageLayout = {
  beforeBody: [Component.PageIntro()],
  left: [],
  right: [],
}
