import { t } from "./language";
import type { CpuTemperatureSource, SystemSnapshot } from "@elysium/os-contracts";

const temperatureLabels: Record<CpuTemperatureSource, string> = {
  get package() { return t('封装温度', 'Package temperature'); },
  get hottestCore() { return t('最高核心温度', 'Hottest core'); },
  get die() { return t('芯片结温', 'Die temperature'); },
  get soc() { return t('SoC 温度', 'SoC temperature'); },
};

export function cpuUsageLabel(resources?: SystemSnapshot["resources"]) {
  return resources?.cpuUsageWindowSeconds === 5 ? t('处理器使用率（过去 5 秒平均）', 'CPU usage (5-second average)') : t('处理器使用率', 'CPU usage');
}

export function cpuTemperatureLabel(source?: CpuTemperatureSource | null) {
  return source ? temperatureLabels[source] : t('处理器温度', 'CPU temperature');
}
