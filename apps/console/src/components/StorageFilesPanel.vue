<script setup lang="ts">
import { formatDateTime, t } from "../services/locale";
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import type { AuthSession, StorageDirectoryPage, StorageFileEntry, StorageRecycledEntry } from "@elysium/os-contracts";
import OsGlass from "./OsGlass.vue";
import { GatewayHttpError } from "../services/authGateway";
import { HttpStorageGateway, storageDownloadUrl } from "../services/storageGateway";
import { StorageFileActions, storageFileToken } from "../services/storageFileActions";
import { formatBytes } from "../services/storageFormat";
import { storageText } from "../services/storageText";

const props = defineProps<{ session?: AuthSession }>();
const emit = defineEmits<{ close: []; sessionExpired: []; changed: [] }>();
const gateway = new HttpStorageGateway();
const actions = new StorageFileActions();
const life = new AbortController();
type Crumb = { id: string; name: string };
type Edit = { kind: "create" } | { kind: "rename" | "remove"; item: StorageFileEntry } | { kind: "erase"; item: StorageRecycledEntry };
const path = ref<Crumb[]>([]);
const cursors = ref<string[]>([]);
const page = ref<StorageDirectoryPage>();
const showDeleted = ref(false);
const deleted = ref<Awaited<ReturnType<StorageFileActions["deleted"]>>>();
const busy = ref(false), error = ref("");
const notice = ref<string | (() => string)>("");
const noticeText = computed(() => typeof notice.value === "function" ? notice.value() : storageText(notice.value));
const edit = ref<Edit>(), name = ref(""), nameField = ref<HTMLInputElement>();
const moving = ref<StorageFileEntry>(), moveOrigin = ref("");
const picker = ref<HTMLInputElement>();
const csrf = computed(() => props.session?.authenticated && props.session.capabilities.includes("system.update.write") ? props.session.csrfToken : null);
const location = computed(() => path.value.map(crumb => crumb.name));
const ready = computed(() => !busy.value && !!(showDeleted.value ? deleted.value : page.value));
const mayMoveHere = computed(() => moving.value && (path.value.at(-1)?.id ?? "") !== moveOrigin.value
  && !path.value.some(crumb => crumb.id === moving.value?.directory));

function describe(failure: unknown): string {
  if (failure instanceof GatewayHttpError) {
    if (failure.status === 401 || failure.code === "csrf_rejected") emit("sessionExpired");
    if (failure.status === 403) return "当前账号没有此操作权限，请核对登录状态。";
    if (failure.status === 409 && !failure.code) return "目录内容已变化或超出读取范围，请刷新目录。";
    if (failure.status === 404) return "找不到该项目或文件夹，请刷新目录或返回上一级。";
  }
  if (failure instanceof TypeError || (failure instanceof Error && ["TimeoutError", "AbortError"].includes(failure.name))) {
    return "连接中断，请刷新后核对文件。";
  }
  return failure instanceof Error ? failure.message : "文件操作暂时无法完成，请刷新后核对。";
}

async function load() {
  busy.value = true; error.value = ""; edit.value = undefined;
  page.value = undefined; deleted.value = undefined;
  try {
    if (showDeleted.value) deleted.value = await actions.deleted(life.signal);
    else page.value = await gateway.readFiles(path.value.at(-1)?.id, cursors.value.at(-1), life.signal);
  } catch (failure) {
    if (!life.signal.aborted) error.value = describe(failure);
  } finally { busy.value = false; }
}

function browse(nextPath = path.value, pages: string[] = [], trash = false) {
  if (busy.value) return;
  notice.value = ""; path.value = nextPath; cursors.value = pages; showDeleted.value = trash;
  if (trash) moving.value = undefined;
  return load();
}

async function begin(action: Edit) {
  if (!csrf.value || !ready.value) return;
  notice.value = ""; error.value = ""; moving.value = undefined; edit.value = action;
  name.value = action.kind === "rename" ? action.item.name : "";
  await nextTick();
  nameField.value?.focus();
  nameField.value?.select();
}
function selectMove(item: StorageFileEntry) {
  edit.value = undefined; notice.value = ""; error.value = "";
  moving.value = item; moveOrigin.value = path.value.at(-1)?.id ?? "";
}

async function write(operation: (token: string) => Promise<void>, success: string | (() => string), progress: string | (() => string)) {
  const token = csrf.value;
  if (!token || !ready.value) return;
  busy.value = true; notice.value = progress; error.value = "";
  try {
    await operation(token);
  } catch (failure) {
    if (!life.signal.aborted) {
      notice.value = ""; error.value = describe(failure);
      // Require a fresh listing after a write whose delivery or receipt is uncertain.
      if (!(failure instanceof GatewayHttpError) || failure.status >= 500 || failure.status === 404) {
        edit.value = undefined; moving.value = undefined;
        page.value = undefined; deleted.value = undefined;
      }
    }
    busy.value = false;
    return;
  }
  if (life.signal.aborted) return;
  emit("changed");
  edit.value = undefined; moving.value = undefined; notice.value = success;
  cursors.value = []; await load();
}

function submit() {
  const action = edit.value;
  if (!action) return;
  if (action.kind === "create" || action.kind === "rename") {
    try { storageFileToken([...location.value, name.value]); }
    catch (failure) { error.value = describe(failure); return; }
  }
  if (action.kind === "create") {
    return write(t => actions.create([...location.value, name.value], t, life.signal), "文件夹已创建。", "正在创建文件夹…");
  }
  if (action.kind === "rename") {
    return write(t => actions.move(action.item, [...location.value, name.value], t, life.signal), "名称已更新。", "正在重命名…");
  }
  if (action.kind === "remove") {
    return write(t => actions.remove(action.item, t, life.signal), "项目已移至最近删除。", "正在删除…");
  }
  if (action.kind === "erase") {
    return write(t => actions.erase(action.item, t, life.signal), "项目已彻底删除。", "正在彻底删除…");
  }
}

function upload(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0]; input.value = "";
  if (!file) return;
  if (file.size > 1024 ** 3) { error.value = "单个文件最大为 1 GiB。"; return; }
  try { storageFileToken([...location.value, file.name]); }
  catch (failure) { error.value = describe(failure); return; }
  return write(t => gateway.uploadFile(file, location.value, t, life.signal), () => t(`已上传「${file.name}」。`, `Uploaded “${file.name}”.`), () => t(`正在上传「${file.name}」…`, `Uploading “${file.name}”…`));
}
function moveHere() {
  const item = moving.value;
  if (item && mayMoveHere.value) return write(t => actions.move(item, [...location.value, item.name], t, life.signal), "项目已移动。", "正在移动…");
}
function originalPath(item: StorageRecycledEntry) {
  try {
    const bytes = Uint8Array.from(atob(item.original.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
    return t("用户文件 / ", "User files / ") + new TextDecoder("utf-8", { fatal: true }).decode(bytes).split("/").join(" / ");
  } catch { return item.name; }
}
onMounted(load);
onBeforeUnmount(() => life.abort());
</script>

<template>
  <OsGlass class="card wide files-panel" :aria-label="t('用户文件管理', 'Manage user files')">
    <div class="card-head"><h2>{{ t('文件', 'Files') }}</h2><button class="text-action" type="button" :disabled="busy && !!notice" @click="emit('close')">{{ t('收起', 'Close') }}</button></div>
    <div class="files-toolbar">
      <nav :aria-label="t('文件位置', 'File location')" class="files-path">
        <button class="text-action" type="button" :disabled="busy" @click="browse([])">{{ t('用户文件', 'User files') }}</button>
        <template v-if="!showDeleted">
          <template v-for="(crumb, i) in path" :key="crumb.id"><span aria-hidden="true">/</span><button class="text-action" type="button" :disabled="busy" @click="browse(path.slice(0, i+1))">{{ crumb.name }}</button></template>
        </template><template v-else><span aria-hidden="true">/</span><strong>{{ t('最近删除', 'Recently deleted') }}</strong></template>
      </nav>
      <div class="files-actions">
        <button class="pill" type="button" :disabled="busy" @click="browse(path, [], showDeleted)">{{ t('刷新', 'Refresh') }}</button>
        <button v-if="!showDeleted" class="pill" type="button" :disabled="busy" @click="browse(path, [], true)">{{ t('最近删除', 'Recently deleted') }}</button>
        <button v-else class="pill" type="button" :disabled="busy" @click="browse()">{{ t('返回文件', 'Back to files') }}</button>
        <template v-if="csrf && !showDeleted && !moving">
          <button class="pill" type="button" :disabled="!ready" @click="begin({kind:'create'})">{{ t('新建文件夹', 'New folder') }}</button>
          <button class="pill" type="button" :disabled="!ready" @click="picker?.click()">{{ t('上传文件', 'Upload file') }}</button>
          <input ref="picker" type="file" hidden :aria-label="t('选择上传文件', 'Choose file to upload')" @change="upload" />
        </template>
      </div>
    </div>
    <p v-if="notice || busy" role="status">{{ noticeText || t('正在读取…', 'Loading…') }}</p>
    <p v-if="error" role="alert">{{ storageText(error) }}</p>
    <form v-if="csrf && edit" class="file-editor" @submit.prevent="submit">
      <label v-if="edit.kind === 'create' || edit.kind === 'rename'">{{ edit.kind === 'create' ? t('新文件夹名称', 'New folder name') : t('新名称', 'New name') }}
        <input ref="nameField" v-model="name" :disabled="busy" required autocomplete="off" @keydown.esc.prevent="edit = undefined" />
      </label>
      <p v-else-if="edit.kind === 'remove'">{{ t(`删除「${edit.item.name}」？`, `Delete “${edit.item.name}”? `) }}{{ edit.item.kind === 'directory' ? t('文件夹及其内容可在「最近删除」中恢复。', 'Restore the folder and its contents from Recently deleted.') : t('可在「最近删除」中恢复。', 'Restore it from Recently deleted.') }}</p>
      <p v-else>{{ t(`彻底删除「${edit.item.name}」？`, `Permanently delete “${edit.item.name}”? `) }}{{ edit.item.kind === 'directory' ? t('文件夹及其内容删除后无法恢复。', 'The folder and its contents cannot be restored.') : t('删除后无法恢复。', 'This cannot be undone.') }}</p>
      <div class="files-actions">
        <button class="pill" type="submit" :disabled="busy || (edit.kind === 'rename' && name === edit.item.name)">{{ ({create:t('创建', 'Create'),rename:t('保存名称', 'Save name'),remove:t('确认删除', 'Confirm deletion'),erase:t('确认彻底删除', 'Delete permanently')})[edit.kind] }}</button>
        <button class="text-action" type="button" :disabled="busy" @click="edit = undefined">{{ t('取消', 'Cancel') }}</button>
      </div>
    </form>
    <div v-if="csrf && moving" class="file-editor">
      <span>{{ t(`为「${moving.name}」选择目标文件夹。`, `Choose a destination for “${moving.name}”.`) }}</span>
      <div class="files-actions"><button class="pill" type="button" :disabled="!ready || !mayMoveHere" @click="moveHere">{{ t('移到此处', 'Move here') }}</button><button class="text-action" type="button" :disabled="busy" @click="moving = undefined">{{ t('取消移动', 'Cancel move') }}</button></div>
    </div>
    <template v-if="!showDeleted && page">
      <ul v-if="page.entries.length" class="files-list">
        <li v-for="item in page.entries" :key="item.name">
          <div><button v-if="item.kind === 'directory'" type="button" class="text-action file-name" :disabled="busy" @click="browse([...path, {id:item.directory, name:item.name}])">{{ item.name }} ›</button>
            <strong v-else class="file-name">{{ item.name }}</strong><small>{{ item.kind === 'file' ? formatBytes(item.sizeBytes) : t('文件夹', 'Folder') }}</small></div>
          <div class="files-actions">
            <a v-if="item.kind === 'file'" class="text-action" :href="storageDownloadUrl(item.file)" download>{{ t('下载', 'Download') }}</a>
            <template v-if="csrf && !moving"><button class="text-action" type="button" :disabled="busy" @click="begin({kind:'rename',item})">{{ t('重命名', 'Rename') }}</button><button class="text-action" type="button" :disabled="busy" @click="selectMove(item)">{{ t('移动', 'Move') }}</button><button class="text-action" type="button" :disabled="busy" @click="begin({kind:'remove',item})">{{ t('删除', 'Delete') }}</button></template>
          </div>
        </li>
      </ul>
      <p v-else>{{ cursors.length || page.nextCursor ? t('本页没有可显示的项目。', 'No items on this page.') : t('此文件夹为空。', 'This folder is empty.') }}</p>
      <div v-if="cursors.length || page.nextCursor" class="files-actions file-pages">
        <button class="pill" type="button" :disabled="busy || !cursors.length" @click="browse(path, cursors.slice(0,-1))">{{ t('上一页', 'Previous') }}</button>
        <span>{{ t(`第 ${cursors.length + 1} 页`, `Page ${cursors.length + 1}`) }}</span>
        <button class="pill" type="button" :disabled="busy || !page.nextCursor" @click="page.nextCursor && browse(path, [...cursors, page.nextCursor])">{{ t('下一页', 'Next') }}</button>
      </div>
    </template>
    <template v-if="showDeleted && deleted">
      <ul v-if="deleted.length" class="files-list">
        <li v-for="item in deleted" :key="item.id">
          <div><strong class="file-name">{{ item.name }}</strong><small>{{ originalPath(item) }} · {{ formatDateTime(item.recycledAtEpochSeconds * 1000) }}</small></div>
          <div v-if="csrf" class="files-actions">
            <button v-if="!item.removing" class="text-action" type="button" :disabled="busy" @click="write(token => actions.restore(item, token, life.signal), '项目已恢复到原位置。', '正在恢复…')">{{ t('恢复', 'Restore') }}</button>
            <button class="text-action" type="button" :disabled="busy" @click="begin({kind:'erase',item})">{{ item.removing ? t('继续彻底删除', 'Resume permanent deletion') : t('彻底删除', 'Delete permanently') }}</button>
          </div>
        </li>
      </ul>
      <p v-else>{{ t('没有最近删除的项目。', 'No recently deleted items.') }}</p>
    </template>
  </OsGlass>
</template>

<style scoped>
.files-toolbar,.files-path,.files-actions,.file-editor,.files-list li { display:flex; flex-wrap:wrap; align-items:center; gap:10px; }
.files-toolbar,.files-list li { justify-content:space-between; }
.files-path,.files-list li > div,.files-actions,.file-editor > * { min-width:0; max-width:100%; }
.files-panel { min-width:0; overflow-wrap:anywhere; }
.files-actions button,.files-path button,.file-name { max-width:100%; }
.file-editor input { min-width:0; }
.files-panel .card-head .text-action { min-height:36px; }
.files-path button,.file-name,.file-editor p,.files-list small { overflow-wrap:anywhere; }
.files-path button,.file-name { text-align:start; }
.files-list { list-style:none; padding:0; margin:12px 0 0; }
.files-list li,.file-editor { padding-block:12px; border-top:1px solid var(--os-divider); }
.files-list small { display:block; color:var(--os-muted); }
.file-editor { margin-top:12px; }
.file-editor label { display:grid; gap:4px; max-width:100%; }
.file-editor input { font:inherit; color:inherit; background:transparent; border:1px solid var(--os-border); border-radius:8px; padding:6px 8px; width:18em; max-width:100%; }
.file-editor p { margin:0; }
.file-pages { margin-top:12px; }
</style>
