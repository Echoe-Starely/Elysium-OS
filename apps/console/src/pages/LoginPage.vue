<script setup lang="ts">
import { t } from "../services/language";
import { computed, inject, onBeforeUnmount, provide, ref, useId, watch } from "vue";
import { animateElement } from "@elysium/ui";
import BrandLogo from "../components/BrandLogo.vue";
import OsGlass from "../components/OsGlass.vue";
import ThemeControl from "../components/ThemeControl.vue";
import { consoleGlassPreferences, timing } from "../integrations/elysium-ui/appearance";
import "../styles/login.css";

const props = defineProps<{
  theme: "light" | "dark";
  setup: boolean;
  checking: boolean;
  busy: boolean;
  unavailable: boolean;
  invalid: boolean;
  error: string;
}>();
const emit = defineEmits<{ submit: []; retry: []; theme: [value: "light" | "dark"] }>();
const username = defineModel<string>("username", { required: true });
const password = defineModel<string>("password", { required: true });
const confirmation = defineModel<string>("confirmation", { required: true });
const preferences = inject(consoleGlassPreferences);
provide(consoleGlassPreferences, computed(() => ({
  blur: preferences?.value.blur ?? 8,
  displacement: preferences?.value.displacement ?? 20,
  opacity: props.theme === "dark" ? 48 : 87,
})));
const id = useId();
const showPassword = ref(false), showConfirmation = ref(false);
const progress = ref<HTMLSpanElement>();
let rotation: ReturnType<typeof animateElement> | undefined;
watch(progress, element => {
  rotation?.dispose();
  rotation = element ? animateElement(element, {
    keyframes: [{ transform: "rotate(0deg)" }, { transform: "rotate(360deg)" }],
    timing: { ...timing(1000), easing: "linear", iterations: 60 }, reducedMotion: "system",
  }) : undefined;
}, { flush: "post" });
watch(() => [props.setup, props.busy], () => { showPassword.value = false; showConfirmation.value = false; });
onBeforeUnmount(() => rotation?.dispose());
const title = computed(() => props.checking ? t('正在连接本机', 'Connecting to your router') : props.unavailable ? t('连接暂时不可用', 'Connection unavailable') : props.setup ? t('开启你的 Elysium', 'Set up Elysium') : t('欢迎回来', 'Welcome back'));
const lock = "M5 9h10q2 0 2 2v6q0 2-2 2H5q-2 0-2-2v-6q0-2 2-2ZM6 9V6a4 4 0 1 1 8 0v3M10 13v2";
const shield = "M10 1 17 4v6c0 4-3 7-7 9-4-2-7-5-7-9V4ZM6.5 10 9 12.5 13.5 8";
const eye = "M1 10c4-7 14-7 18 0-4 7-14 7-18 0Zm12 0a3 3 0 1 0-6 0 3 3 0 1 0 6 0Z";
const wallpaper = `${import.meta.env.BASE_URL}assets/login-nebula.jpg`;
</script>

<template>
  <section class="login-layout" :aria-label="t('Elysium OS 本机登录', 'Local Elysium OS sign-in')">
    <div class="login-backdrop" :style="{ backgroundImage: `url(${JSON.stringify(wallpaper)})` }" aria-hidden="true"></div>
    <header class="login-header">
      <div class="login-brand"><BrandLogo /><span>Elysium OS</span></div>
      <ThemeControl :theme="theme" icon-only @theme="emit('theme', $event)" />
    </header>

    <div class="login-content">
      <div class="login-hero" aria-hidden="true">
        <BrandLogo class="login-hero-mark" />
        <p class="login-hero-title">Elysium OS</p>
        <p class="login-hero-caption">{{ t('你的网络，你的空间。', 'Your network, your space.') }}</p>
        <span class="login-hero-line"></span>
      </div>

      <OsGlass as="section" class="login-card" optical :aria-labelledby="`${id}-title`" :aria-busy="checking || busy">
        <OsGlass as="div" class="login-emblem" :opacity="theme === 'dark' ? 20 : 40">
          <svg class="login-icon" viewBox="0 0 20 20" aria-hidden="true"><path :d="setup ? shield : lock" /></svg>
        </OsGlass>
        <div class="login-intro">
          <h1 :id="`${id}-title`">{{ title }}</h1>
          <p>{{ checking ? t('正在检查本机管理会话…', 'Checking your session…') : unavailable ? t('请检查设备连接后重试。', 'Check the router connection and try again.') : setup ? t('设置密码，开始管理你的设备。', 'Set a password to begin managing this device.') : t('登录以管理设备与家庭网络。', 'Sign in to manage your router and home network.') }}</p>
        </div>

        <div v-if="checking" class="login-connecting" role="status">
          <span ref="progress" class="login-progress" aria-hidden="true"><svg class="login-icon" viewBox="0 0 20 20"><path d="M18 10a8 8 0 1 1-8-8" /></svg></span>
          <span>{{ t('正在连接…', 'Connecting…') }}</span>
        </div>
        <div v-else-if="unavailable" class="login-unavailable">
          <p class="login-feedback" role="alert">{{ error }}</p>
          <button type="button" class="login-submit" @click="emit('retry')">{{ t('重新连接', 'Reconnect') }}</button>
        </div>
        <form v-else class="login-form" @submit.prevent="emit('submit')">
          <fieldset :disabled="busy" class="login-fields">
            <div v-if="!setup" class="login-field">
              <label :for="`${id}-username`">{{ t('用户名', 'Username') }}</label>
              <div class="login-input-wrap">
                <input :id="`${id}-username`" v-model="username" class="login-input" name="username" autocomplete="username" autocapitalize="none" :spellcheck="false" required :aria-invalid="invalid" :aria-describedby="error ? `${id}-error` : undefined">
              </div>
            </div>
            <div class="login-field">
              <label :for="`${id}-password`">{{ setup ? t('设置密码', 'Set a password') : t('密码', 'Password') }}</label>
              <div class="login-input-wrap login-input-wrap--password">
                <input :id="`${id}-password`" v-model="password" class="login-input" name="password" :type="showPassword ? 'text' : 'password'" :autocomplete="setup ? 'new-password' : 'current-password'" :placeholder="setup ? t('至少 6 个字符', 'At least 6 characters') : t('输入登录密码', 'Enter your password')" :minlength="setup ? 6 : undefined" required :aria-invalid="invalid" :aria-describedby="error ? `${id}-error` : undefined">
                <button type="button" class="login-eye" :aria-label="showPassword ? t('隐藏密码', 'Hide password') : t('显示密码', 'Show password')" :aria-pressed="showPassword" :aria-controls="`${id}-password`" @click="showPassword = !showPassword">
                  <svg class="login-icon" viewBox="0 0 20 20" aria-hidden="true"><path :d="eye" /><path v-if="showPassword" d="m3 3 14 14" /></svg>
                </button>
              </div>
            </div>
            <div v-if="setup" class="login-field">
              <label :for="`${id}-confirmation`">{{ t('确认密码', 'Confirm password') }}</label>
              <div class="login-input-wrap login-input-wrap--password">
                <input :id="`${id}-confirmation`" v-model="confirmation" class="login-input" name="confirmation" :type="showConfirmation ? 'text' : 'password'" autocomplete="new-password" :placeholder="t('再次输入密码', 'Enter your password again')" minlength="6" required :aria-invalid="invalid" :aria-describedby="error ? `${id}-error` : undefined">
                <button type="button" class="login-eye" :aria-label="showConfirmation ? t('隐藏确认密码', 'Hide password confirmation') : t('显示确认密码', 'Show password confirmation')" :aria-pressed="showConfirmation" :aria-controls="`${id}-confirmation`" @click="showConfirmation = !showConfirmation">
                  <svg class="login-icon" viewBox="0 0 20 20" aria-hidden="true"><path :d="eye" /><path v-if="showConfirmation" d="m3 3 14 14" /></svg>
                </button>
              </div>
            </div>
          </fieldset>
          <div class="login-feedback" aria-live="polite" aria-atomic="true">
            <template v-if="error">
              <svg class="login-icon" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8" /><path d="M10 5v6m0 3v.5" /></svg>
              <p :id="`${id}-error`" role="alert">{{ error }}</p>
            </template>
          </div>
          <button type="submit" class="login-submit" :disabled="busy" :aria-busy="busy">
            <span>{{ busy ? (setup ? t('正在设置…', 'Setting up…') : t('正在登录…', 'Signing in…')) : setup ? t('设置密码并进入', 'Set password and continue') : t('登录', 'Sign in') }}</span>
            <span v-if="busy" ref="progress" class="login-progress login-submit-icon" aria-hidden="true"><svg class="login-icon" viewBox="0 0 20 20"><path d="M18 10a8 8 0 1 1-8-8" /></svg></span>
            <svg v-else class="login-icon login-submit-icon" viewBox="0 0 20 20" aria-hidden="true"><path d="M3 10h14m-6-6 6 6-6 6" /></svg>
          </button>
          <p class="login-security">
            <svg v-if="!setup" class="login-icon" viewBox="0 0 20 20" aria-hidden="true"><path :d="shield" /></svg>
            {{ setup ? t('密码仅用于此设备的管理登录。', 'This password is for managing this device only.') : t('本机管理 · 安全登录', 'Local management · Secure sign-in') }}
          </p>
        </form>
      </OsGlass>
    </div>

    <footer class="login-footer">
      <span class="login-wordmark">ELYSIUM</span>
      <span class="login-local"><svg class="login-icon" viewBox="0 0 20 20" aria-hidden="true"><path :d="shield" /></svg>{{ t('本机管理', 'Local management') }}</span>
    </footer>
  </section>
</template>
