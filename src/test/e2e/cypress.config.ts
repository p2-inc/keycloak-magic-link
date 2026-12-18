import { defineConfig } from "cypress";

export default defineConfig({
  e2e: {
    baseUrl: 'http://localhost:8080/',
    env: {
      mailhogUrl: process.env.MAILHOG_URL || 'undefined',
      adminUser: process.env.KC_ADMIN_USER || 'admin',
      adminPassword: process.env.KC_ADMIN_PASSWORD || 'admin',
      generatedMagicLink: process.env.GENERATED_MAGIC_LINK || 'undefined',
      generatedMagicLinkV2: process.env.GENERATED_MAGIC_LINK_V2 || 'undefined',
      invalidLoginHintLink: process.env.INVALID_LOGIN_HINT_LINK || 'undefined',
      linkUserA:       process.env.LINK_USER_A        || 'undefined',
      linkUserBAuto:   process.env.LINK_USER_B_AUTO   || 'undefined',
      linkUserBConfirm: process.env.LINK_USER_B_CONFIRM || 'undefined',
      linkUserBCancel: process.env.LINK_USER_B_CANCEL  || 'undefined',
    },
    reporter: 'cypress-multi-reporters',
    reporterOptions: {
      configFile: 'reporter-config.json'
    },
    setupNodeEvents(on) {
      on('task', {
        log(message) {
          console.log(message)
          return null
        },
      })
    },
  },
});
