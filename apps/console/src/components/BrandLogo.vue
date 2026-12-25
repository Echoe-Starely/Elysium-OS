<script setup lang="ts">
const source = `${import.meta.env.BASE_URL}assets/elysium-logo-translucent.svg`;
</script>

<template>
  <span class="brand-logo" aria-hidden="true"><img :src="source" alt="" draggable="false"></span>
</template>
