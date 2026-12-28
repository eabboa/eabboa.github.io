import { QuartzConfig } from "./quartz/cfg"
import * as Plugin from "./quartz/plugins"
import { shareCard } from "./quartz/util/shareCard"

const colors = {
  light: "#131315",
  lightgray: "#2a2a2e",
  gray: "#a19f9a",
  darkgray: "#cfcdc8",
  dark: "#f1efea",
  secondary: "#f0b64a",
  tertiary: "#ffd384",
  highlight: "#1d1d20",
  textHighlight: "#b3862f88",
}

/**
 * Quartz 4 Configuration
 *
 * See https://quartz.jzhao.xyz/configuration for more information.
 */
const config: QuartzConfig = {
  configuration: {
    pageTitle: "Enes Arda Baydaş",
    pageTitleSuffix: "",
    enableSPA: true,
    enablePopovers: false,
    analytics: {
      provider: "plausible",
    },
    locale: "en-US",
    baseUrl: "enesardabaydas.dev",
    ignorePatterns: ["private", "templates", ".obsidian", "**/*.py"],
    defaultDateType: "published",
    theme: {
      // the font files are in quartz/static/fonts, so no visitor data goes to Google
      fontOrigin: "local",
      cdnCaching: false,
      typography: {
        header: "DM Sans",
        body: "DM Sans",
        code: "JetBrains Mono",
      },
      // the site is dark only, so both modes share one set of colours
      colors: { lightMode: colors, darkMode: colors },
    },
  },
  plugins: {
    transformers: [
      Plugin.FrontMatter(),
      Plugin.CreatedModifiedDate({
        priority: ["frontmatter", "git", "filesystem"],
      }),
      Plugin.SyntaxHighlighting({
        theme: {
          light: "github-dark-high-contrast",
          dark: "github-dark-high-contrast",
        },
        keepBackground: false,
      }),
      Plugin.ObsidianFlavoredMarkdown({ enableInHtmlEmbed: false }),
      Plugin.GitHubFlavoredMarkdown(),
      Plugin.TableOfContents(),
      Plugin.CrawlLinks({ markdownLinkResolution: "shortest" }),
      Plugin.Description(),
      Plugin.ImageSize(),
    ],
    filters: [Plugin.RemoveDrafts()],
    emitters: [
      Plugin.AliasRedirects(),
      Plugin.ComponentResources(),
      Plugin.ContentPage(),
      Plugin.FolderPage(),
      Plugin.TagPage(),
      Plugin.ContentIndex({
        enableSiteMap: true,
        enableRSS: true,
      }),
      Plugin.Assets(),
      Plugin.Static(),
      Plugin.Favicon(),
      Plugin.NotFoundPage(),
      Plugin.CustomOgImages({ imageStructure: shareCard }),
    ],
  },
}

export default config
