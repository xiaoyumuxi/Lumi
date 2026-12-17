import { Clipboard, openUrl, Scroll, signal, Text, View } from "nsh";
import { Input } from "nsh/base";
import { api } from "../api";
import { Btn } from "../ui";
import { notify, pinging, pingPeer, setSystemLink, tsLinkPending, tsSystem } from "../store";

export function SystemTailnet() {
  const query = signal("");
  const opening = signal(false);
  const enabled = () => tsSystem()?.enabled === true;
  const devices = () => {
    const st = tsSystem();
    const rows = (st?.peers ?? []).filter(p => !p.self && p.ip !== st?.self?.ip);
    if (st?.self) rows.unshift({ ...st.self, self: true });
    const q = query().trim().toLowerCase();
    return rows.filter(p => !q || `${p.name} ${p.ip} ${p.ipv6 || ""} ${p.fqdn} ${p.os}`.toLowerCase().includes(q));
  };
  const title = () => {
    const st = tsSystem();
    if (!st) return "正在读取联动状态…";
    if (!st.enabled) return "在 Lumi 查看你的设备";
    if (!st.available) return "无法连接本机 Tailscale";
    if (st.backendState === "NeedsLogin") return "请在 Tailscale 中登录";
    if (st.backendState === "NeedsMachineAuth") return "等待管理员批准此设备";
    if (st.backendState === "Running") return st.networkName || "已连接到 Tailnet";
    return "请在 Tailscale 中连接网络";
  };
  async function launch() {
    if (opening()) return;
    opening.set(true);
    try {
      const res = await api.loginTailscale();
      if (!res.opened) notify("请手动打开系统中的 Tailscale 客户端", "info");
    } catch { notify("请手动打开 Tailscale，登录后回到这里", "info"); }
    finally { opening.set(false); }
  }
  async function download() {
    try { if ((await openUrl("https://tailscale.com/download")).opened) return; } catch {}
    notify("请在浏览器访问 tailscale.com/download", "info");
  }
  return <Scroll class="flex-1" contentClass="gap-3 px-4 py-4 pb-8">
    <View class="gap-3 rounded-2xl border border-border bg-card p-4">
      <Text class="text-xs font-medium text-muted-foreground">Tailscale · 系统客户端</Text>
      <Text class="text-lg font-semibold text-foreground">{title()}</Text>
      <Text class="text-sm text-muted-foreground">{enabled() ? "登录、连接和出口由官方客户端管理。关闭联动只停止同步，不会断开系统 VPN。" : "已安装 Tailscale？开启本次联动后，可查看设备、复制内网地址和测试连接。Lumi 不会修改你的代理出口。"}</Text>
      <View class="flex-row flex-wrap gap-2">
        <If when={enabled()}>
          <Btn kind="primary" size="sm" disabled={opening()} onPress={launch}><Text class="text-sm text-primary-foreground">打开 Tailscale</Text></Btn>
        </If>
        <Btn kind={enabled() ? "outline" : "primary"} size="sm" disabled={tsLinkPending() || !tsSystem()} onPress={() => void setSystemLink(!enabled())}>
          <Text class={enabled() ? "text-sm text-foreground" : "text-sm text-primary-foreground"}>{tsLinkPending() ? "正在更新…" : enabled() ? "关闭联动" : "开启联动"}</Text>
        </Btn>
        <If when={!enabled() || !tsSystem()?.available}>
          <Btn kind="outline" size="sm" onPress={download}><Text class="text-sm text-foreground">下载官方客户端</Text></Btn>
        </If>
      </View>
    </View>
    <If when={enabled() && tsSystem()?.backendState === "Running"}>
      <Input class="h-10 rounded-xl border border-input bg-surface px-3 text-sm text-foreground" value={query()} onChange={({value}) => query.set(value)} placeholder="搜索设备名、系统或内网地址" accessibilityLabel="搜索 Tailscale 设备" />
      <If when={!devices().length}><Text class="text-sm text-muted-foreground">{query().trim() ? "没有匹配的设备" : "还没有可显示的设备"}</Text></If>
      <Each of={devices()} key={p => p.stableId || p.ip}>
        {p => <View class="gap-2 rounded-xl border border-border bg-card p-3">
          <Text class="text-sm font-semibold text-foreground">{p().name || p().fqdn || p().ip}{p().self ? " · 本机" : ""}</Text>
          <Text class="text-xs text-muted-foreground">{`${p().online ? "在线" : "离线"} · ${p().ip || p().ipv6 || "尚未分配地址"}`}</Text>
          <View class="flex-row flex-wrap gap-2">
            <Btn kind="outline" size="sm" disabled={!p().ip && !p().ipv6} onPress={() => { Clipboard.writeText(p().ip || p().ipv6 || ""); notify("已复制内网地址"); }}><Text class="text-sm text-foreground">复制地址</Text></Btn>
            <If when={!p().self && p().online && !!p().ip}>
              <Btn kind="outline" size="sm" disabled={pinging()[p().ip]} onPress={() => pingPeer(p().ip)}><Text class="text-sm text-foreground">{pinging()[p().ip] ? "测试中…" : "测试连接"}</Text></Btn>
            </If>
          </View>
        </View>}
      </Each>
    </If>
  </Scroll>;
}
