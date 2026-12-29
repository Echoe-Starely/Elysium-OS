<script setup lang="ts">
import { t } from "../services/language";
import PageHeading from "../components/PageHeading.vue";
import EthernetPortIcon from "../components/EthernetPortIcon.vue";
import { computed, ref } from "vue";
import type { SystemSnapshot } from "@elysium/os-contracts";
import OsGlass from "../components/OsGlass.vue";
import TrendPlot from "../components/TrendPlot.vue";
import type { TrendSample } from "../services/trendHistory";
import { useLiveTraffic } from "../services/liveTraffic";
import { trafficRate } from "../services/trafficRate";
import { cpuTemperatureLabel, cpuUsageLabel } from "../services/processorMetrics";
import { portName, linkLabel, negotiatedSpeed, portAddresses, portCounters, portNegotiation, portRoleLabel } from "../services/networkPortDisplay";
const props = defineProps<{ active: boolean; snapshot?: SystemSnapshot; samples: TrendSample[]; error: string }>();
const emit = defineEmits<{ navigate: [section: string]; "session-expired": [] }>();
const resources = computed(() => props.snapshot?.resources);
const ports = computed(() => props.snapshot?.ports ?? []);
const alerts = computed(() => props.snapshot?.alerts.filter(item => item.id !== "openwrt-live-readonly") ?? []);
const online = computed(() => props.snapshot?.network.internet === "online");
const connectionLabel = computed(() => {
  const network = props.snapshot?.network;
  if (!network) return props.error ? t("读取失败", "Unavailable") : t("读取中", "Loading");
  if (online.value) return t("已连接", "Connected");
  if (network.internet === "offline") return t("未连接", "Disconnected");
  if (network.internet === "degraded") return t("连接受限", "Limited connectivity");
  if (network.ipv4 === "online" && network.ipv6 === "online") return t("已获取 IPv4 和 IPv6 地址", "IPv4 and IPv6 assigned");
  if (network.ipv4 === "online") return t("已获取 IPv4 地址", "IPv4 assigned");
  if (network.ipv6 === "online") return t("已获取 IPv6 地址", "IPv6 assigned");
  if (network.ipv4 === "offline" && network.ipv6 === "offline") return t("未获取外网地址", "No WAN address");
  return t("外网状态未知", "WAN status unknown");
});
const percent = (used: number, total: number) => total > 0 ? Math.round(100 * used / total) : 0;
const size = (bytes: number) => (bytes / 1024 ** 3).toFixed(1);
const minutes = ref<1 | 5>(5);
const enabled = () => props.active && props.snapshot?.source === "openwrt";
const { data: traffic, state: trafficState, legacy } = useLiveTraffic(enabled, () => emit("session-expired"));
const latest = computed(() => {
  if (!enabled() || legacy.value) return props.snapshot?.network;
  if (trafficState.value !== "ready") return undefined;
  return traffic.value?.points.at(-1);
});
const down = computed(() => trafficRate(latest.value?.downloadMbps));
const up = computed(() => trafficRate(latest.value?.uploadMbps));
const interval = computed(() => {
  if (!enabled() || legacy.value) return "";
  if (trafficState.value === "paused") return t("采样已暂停", "Sampling paused");
  if (trafficState.value === "waiting" || !traffic.value?.intervalMs) return t("等待采样", "Waiting for sample");
  const seconds = Number((traffic.value.intervalMs / 1000).toFixed(1));
  return t(`近 ${seconds} 秒平均`, `${seconds} s average`);
});
const managementHost = location.hostname;
</script>

<template>
  <PageHeading class="home-heading"><div><h1>{{ t('网络总览', 'Network overview') }}</h1><p>{{ snapshot ? snapshot.device.hostname + " · " + snapshot.device.model : "Elysium OS" }}</p></div><div class="heading-actions"><span v-if="online" class="badge good">{{ t('外网已连接', 'Internet connected') }}</span><OsGlass as="button" type="button" class="pill" @click="emit('navigate','network')"><span>{{ t('查看网络', 'View network') }}</span></OsGlass></div></PageHeading>
  <p v-if="error" class="page-message" role="status">{{ error }}</p>
  <div class="page-grid home-overview">
    <OsGlass class="card home-traffic" optical>
      <div class="card-head"><h2>{{ online ? t('网络运行正常', 'Network online') : t('网络状态', 'Network status') }}</h2><span :class="['badge', { good:online }]">{{ connectionLabel }}</span></div>
      <div class="traffic-numbers">
        <div><small class="traffic-download">{{ t('实时下行', 'Download') }}</small><strong>{{ down.value }}</strong><span v-if="down.unit">{{ down.unit }}</span></div>
        <div><small class="traffic-upload">{{ t('实时上行', 'Upload') }}</small><strong>{{ up.value }}</strong><span v-if="up.unit">{{ up.unit }}</span></div>
        <div class="traffic-period">
          <small>{{ interval }}</small>
          <eu-segmented :aria-label="t('速率图时间范围', 'Traffic time range')" :value="String(minutes)"
            @eu-change="minutes = $event.detail.value === '1' ? 1 : 5">
            <button type="button" value="1">{{ t('1 分钟', '1 min') }}</button>
            <button type="button" value="5">{{ t('5 分钟', '5 min') }}</button>
          </eu-segmented>
        </div>
      </div>
      <TrendPlot :samples="samples" :minutes="minutes" :traffic-history="traffic ?? snapshot?.network.trafficHistory" kind="traffic" />
    </OsGlass>
    <OsGlass class="card home-connections" optical>
      <div class="card-head"><h2>{{ t('连接概览', 'Connections') }}</h2><button type="button" class="text-action" @click="emit('navigate','network')">{{ t('查看详情 ›', 'Details ›') }}</button></div>
      <dl class="connection-list">
        <div v-for="port in ports" :key="port.id" class="connection-port">
          <dt>{{ portName(port.label) }} <small>{{ portRoleLabel[port.role] }}</small></dt>
          <dd><span class="link-state" :data-link="port.link">{{ linkLabel[port.link] }}</span><span v-if="negotiatedSpeed(port)"> · {{ negotiatedSpeed(port) }}</span></dd>
        </div>
        <div><dt>{{ t('管理地址', 'Management address') }}</dt><dd>{{ managementHost }}</dd></div>
        <div v-if="snapshot?.devices.online != null"><dt>{{ t('在线设备', 'Online devices') }}</dt><dd>{{ snapshot.devices.online }}{{ t(' 台', '') }}</dd></div>
      </dl>
    </OsGlass>
    <OsGlass class="card wide home-resources">
      <div class="card-head"><h2>{{ t('系统资源', 'System resources') }}</h2><small v-if="snapshot">{{ snapshot.device.model }} {{ t('· 已运行', '· Uptime') }} {{ Math.floor(snapshot.device.uptimeSeconds / 86400) }} {{ t('天', 'd') }} {{ Math.floor(snapshot.device.uptimeSeconds / 3600) % 24 }} {{ t('小时', 'h') }}</small></div>
      <div class="three-columns">
        <div>
          <small>{{ cpuUsageLabel(resources) }}</small>
          <div class="metric"><strong>{{ resources?.cpuPercent ?? "—" }}</strong><span v-if="resources?.cpuPercent != null">%</span>
            <small>{{ cpuTemperatureLabel(resources?.cpuTemperatureSource) }} {{ resources?.cpuTemperatureCelsius == null ? "—" : resources.cpuTemperatureCelsius + "°C" }}</small>
          </div>
          <progress max="100" :value="resources?.cpuPercent ?? undefined" :aria-label="cpuUsageLabel(resources)" />
        </div>
        <div><small>{{ t('内存', 'Memory') }}</small><div class="metric"><strong>{{ resources ? size(resources.memoryUsedBytes) : "—" }}</strong><span>GiB</span><small v-if="resources">{{ t('共', 'of') }} {{ size(resources.memoryTotalBytes) }} GiB</small></div><progress max="100" :value="resources ? percent(resources.memoryUsedBytes, resources.memoryTotalBytes) : 0" :aria-label="t('内存使用率', 'Memory usage')" /></div>
        <div><small>{{ t('系统存储', 'System storage') }}</small><div class="metric"><strong>{{ resources ? size(resources.storageUsedBytes) : "—" }}</strong><span>GiB</span><small v-if="resources">{{ t('共', 'of') }} {{ size(resources.storageTotalBytes) }} GiB</small></div><progress max="100" :value="resources ? percent(resources.storageUsedBytes, resources.storageTotalBytes) : 0" :aria-label="t('系统存储使用率', 'System storage usage')" /></div>
      </div>
    </OsGlass>
    <OsGlass class="card wide home-ports">
      <div class="card-head"><h2>{{ t('端口状态', 'Port status') }}</h2><button type="button" class="text-action" @click="emit('navigate','status')">{{ t('全部事件 ›', 'All events ›') }}</button></div>
      <div v-if="ports.length" class="home-port-grid">
        <article v-for="port in ports" :key="port.id" class="home-port">
          <div class="home-port-head"><EthernetPortIcon /><div><h3>{{ portName(port.label) }}</h3><small>{{ portRoleLabel[port.role] }} · {{ port.id }}</small></div></div>
          <p class="home-port-link"><span class="link-state" :data-link="port.link">{{ linkLabel[port.link] }}</span><span v-if="portNegotiation(port)"> · {{ portNegotiation(port) }}</span></p>
          <dl class="home-port-facts">
            <div v-if="port.addresses"><dt>{{ port.addresses.scope === "lan" ? t('共享内网接口', 'Shared LAN interface') : t('外网接口', 'WAN interface') }}</dt><dd>{{ [port.addresses.interfaceName, port.addresses.deviceName].filter(Boolean).join(' · ') }}</dd></div>
            <div v-for="fact in portAddresses(port.role, port)" :key="fact.label"><dt>{{ fact.label }}</dt><dd v-for="value in fact.values" :key="value">{{ value }}</dd></div>
            <div v-for="fact in portCounters(port)" :key="fact.label"><dt>{{ fact.label }}</dt><dd>{{ fact.values[0] }}</dd></div>
          </dl>
        </article>
      </div>
      <p v-else>{{ snapshot || error ? t('暂无物理端口数据', 'No physical port data') : t('正在读取物理端口…', 'Reading physical ports…') }}</p>
      <section v-if="alerts.length" class="home-port-events"><h3>{{ t('重要动态', 'Recent alerts') }}</h3>
        <div v-for="alert in alerts" :key="alert.id" class="event-line"><i :data-severity="alert.severity"></i><strong>{{ alert.title }}</strong><span>{{ alert.detail }}</span></div>
      </section>
    </OsGlass>
  </div>
</template>
