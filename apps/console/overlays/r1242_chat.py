"""Stage the native r1242 console and new Chat platform panel in a fresh directory."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import stat
import tempfile


CONSOLE = Path(__file__).resolve().parents[1]
# Sorted relative POSIX path, NUL, and raw SHA-256 of every frozen file copied.
FROZEN_TREE = "bf9ef1f2639a782f54455bd66ff33f90f3ae087fe82f821cb1b1927ec325bcbe"
EXCLUDED = {"dist", "node_modules", "ChatBiliAccountPanel.vue", "ChatBiliActivity.vue",
            "ChatXAccountPanel.vue", "ChatWebsitePanel.vue", "chatXAuthorization.ts", "chatFish.ts", "chatXFish.ts"}


def source_mode(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (os.name == "nt" and info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"Unexpected link in console inputs: {path}")
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        raise ValueError(f"Unexpected non-source entry: {path}")
    return info.st_mode


def copy_frozen(baseline, work):
    hashes = {}
    for folder in ("apps/console", "packages/contracts", "node_modules/yaml"):
        root = baseline / folder
        for directory in (baseline, root.parent, root):
            # The original release's node_modules is a junction into its offline build lab.
            if (os.name == "nt" and directory == baseline / "node_modules"
                    and getattr(directory.lstat(), "st_reparse_tag", None) == stat.IO_REPARSE_TAG_MOUNT_POINT
                    and directory.resolve() == (baseline / "../../../r1233-lab/console/node_modules").resolve()):
                continue
            if not stat.S_ISDIR(source_mode(directory)):
                raise ValueError(f"Missing frozen console directory: {directory}")
        pending = [root]
        while pending:
            directory = pending.pop()
            (work / directory.relative_to(baseline)).mkdir(parents=True, exist_ok=True)
            for path in directory.iterdir():
                if folder != "node_modules/yaml" and path.name in EXCLUDED:
                    continue
                if stat.S_ISDIR(source_mode(path)):
                    pending.append(path)
                    continue
                relative = path.relative_to(baseline)
                data = path.read_bytes()
                (work / relative).write_bytes(data)
                shutil.copymode(path, work / relative)
                hashes[relative.as_posix()] = hashlib.sha256(data).digest()
    digest = hashlib.sha256()
    for name in sorted(hashes):
        digest.update(name.encode() + b"\0" + hashes[name])
    if digest.hexdigest() != FROZEN_TREE:
        raise ValueError("The frozen r1242 console, contracts or YAML dependency has changed.")


def stage(baseline, output):
    source_mode(baseline)
    baseline, output = baseline.resolve(), output.resolve()
    if output.is_relative_to(baseline) or baseline.is_relative_to(output) or output.exists():
        raise ValueError("Choose a new staging directory outside the frozen console.")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        work = Path(temporary) / "ui"
        copy_frozen(baseline, work)
        apply_overlay(work)
        if output.exists():
            raise FileExistsError(output)
        work.rename(output)


def apply_overlay(output):
    src = output / "apps/console/src"
    page = src / "pages/ChatPage.vue"
    lines = page.read_text(encoding="utf-8").splitlines()
    rebuilt = []
    for line in lines:
        if line.startswith("import ChatXAccountPanel "):
            rebuilt.append('import ChatPlatformPanel from "../components/ChatPlatformPanel.vue";')
        elif line == "</script>":
            rebuilt.extend([
                "const platformMain = computed(() => {",
                "  const binding = state.value?.rules.behavior;",
                "  if (!online.value || !binding || binding.closeFriendAccountId !== state.value?.qq.accountId) return '';",
                "  return conversations.value.some(item => item.kind === 'private' && item.id === binding.closeFriendQq) ? binding.closeFriendQq : '';",
                "});", line,
            ])
        elif line.startswith("import ChatBiliAccountPanel ") or line.lstrip().startswith("<ChatBiliAccountPanel "):
            continue
        elif line.lstrip().startswith("<ChatXAccountPanel "):
            rebuilt.extend([
                '          <template v-if="props.visible">',
                '            <ChatPlatformPanel v-for="platform in ([\'x\', \'bilibili\'] as const)"',
                '              :key="[platform, online, state.qq.accountId, platformMain, props.csrfToken].join(\'/\')"',
                '              :platform="platform" :account="online ? state.qq.accountId : \'\'"',
                '              :main="platformMain" :model-ready="state.model.verified && !!state.model.model"',
                '              :quiet-window="state.rules.quietHours ? state.rules.quietStart + \'–\' + state.rules.quietEnd : \'\'"',
                '              :csrf-token="props.csrfToken" />',
                '          </template>',
            ])
        elif ".chat-accounts .bili-account" not in line:
            rebuilt.append(line)
    page.write_text("\n".join(rebuilt) + "\n", encoding="utf-8")
    main = src / "main.ts"
    source = main.read_text(encoding="utf-8").replace('import { finishXAuthorization } from "./services/chatXAuthorization";\n', "")
    source = source[:source.index("function mount()")] + 'createApp(App).mount(root);\nroot.setAttribute("aria-busy", "false");\n'
    main.write_text(source, encoding="utf-8")
    contracts = output / "packages/contracts/src/chat.ts"
    other = contracts.read_text(encoding="utf-8")
    other = other[:other.index("export interface ChatWebsite")] + other[other.index("export interface ChatBalance"):]
    contracts.write_text(other[:other.index('export * from "./chatFish.ts";')], encoding="utf-8")
    for file in ("services/chatGateway.ts", "services/chatPlatform.ts", "components/ChatPlatformPanel.vue"):
        local = CONSOLE / "src" / file
        if not stat.S_ISREG(source_mode(local)):
            raise ValueError(f"Missing Chat overlay file: {local}")
        shutil.copy2(local, src / file)
    # Vite needs a local package export; copying just this small source package
    # avoids resolving stale workspace contracts or writing into the frozen UI.
    shutil.copytree(output / "packages/contracts", output / "node_modules/@elysium/os-contracts")


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("baseline", type=Path)
    args.add_argument("output", type=Path)
    options = args.parse_args()
    stage(options.baseline, options.output)
