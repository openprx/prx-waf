import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import { i18n } from './i18n'
import './style.css'
import { completeOidcCallback } from './oidcCallback'

// A single sign-on return is finished before the router reads the address.
void completeOidcCallback().finally(() => {
  const app = createApp(App)
  app.use(createPinia())
  app.use(router)
  app.use(i18n)
  app.mount('#app')
})
