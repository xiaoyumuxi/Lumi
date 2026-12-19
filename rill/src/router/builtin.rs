//! Built-in compact `.rrs` rule sets and default rule profiles embedded in Rill.
//! Compiled once on first use into verified `.rrs` binary bytes so desktop and
//! mobile builds work offline out of the box.
#![forbid(unsafe_code)]

use super::rrs::{RrsBuilder, RuleSet};
use serde_json::{Value, json};
use std::sync::{Arc, OnceLock};

pub const BUILTIN_CN_DIRECT_SET: &str = "cn-direct";
pub const BUILTIN_CN_DIRECT_PROFILE: &str = "builtin-cn-direct";

const LAN_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "lan",
    "home.arpa",
    "internal",
    "localdomain",
];

const LAN_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

const CN_DOMAIN_SUFFIXES: &[&str] = &[
    // Chinese TLDs
    "cn",
    "xn--fiqs8s",
    "xn--fiqz9s",
    "xn--55qx5d",
    "xn--io0a7i",
    // Baidu
    "baidu.com",
    "bdimg.com",
    "bdstatic.com",
    "baidupcs.com",
    "baidubce.com",
    "bcebos.com",
    "hao123.com",
    "tieba.com",
    // Alibaba / Taobao / Alipay / Aliyun
    "alibaba.com",
    "alibabagroup.com",
    "alicdn.com",
    "aliexpress.com",
    "alikunlun.com",
    "alimama.com",
    "alipay.com",
    "alipayobjects.com",
    "aliyun.com",
    "aliyuncs.com",
    "aliyundrive.com",
    "alipan.com",
    "amap.com",
    "autonavi.com",
    "cainiao.com",
    "dingtalk.com",
    "ele.me",
    "fliggy.com",
    "mmstat.com",
    "taobao.com",
    "taobaocdn.com",
    "tbcache.com",
    "tbcdn.com",
    "tmall.com",
    "tmall.hk",
    "ucweb.com",
    "xiami.com",
    "youku.com",
    "yuque.com",
    "1688.com",
    // Tencent / QQ / WeChat
    "qq.com",
    "qqmail.com",
    "qpic.cn",
    "qlogo.cn",
    "gtimg.com",
    "idqqimg.com",
    "myqcloud.com",
    "qcloud.com",
    "qcloudcdn.com",
    "tencent.com",
    "tencent-cloud.net",
    "tencentcs.com",
    "tencentmusic.com",
    "weixin.com",
    "wechat.com",
    "wegame.com",
    "servicewechat.com",
    "wx.qq.com",
    // ByteDance / Douyin / Feishu
    "bytedance.com",
    "bytedance.net",
    "bytecdn.cn",
    "byteimg.com",
    "bytetos.com",
    "douyin.com",
    "douyinpic.com",
    "douyinstatic.com",
    "douyinvod.com",
    "feishu.cn",
    "feishucdn.com",
    "iesdouyin.com",
    "ixigua.com",
    "pstatp.com",
    "snssdk.com",
    "toutiao.com",
    "toutiaocdn.com",
    "volcengine.com",
    "volces.com",
    // JD / Meituan / Pinduoduo / E-commerce
    "jd.com",
    "jd.hk",
    "360buy.com",
    "360buyimg.com",
    "jcloudcs.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "dpfile.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "pddpic.com",
    "suning.com",
    "vip.com",
    "smzdm.com",
    "dangdang.com",
    // Bilibili / Video / Media / Music
    "bilibili.com",
    "bilivideo.com",
    "bilivideo.cn",
    "biliapi.com",
    "biliapi.net",
    "b23.tv",
    "hdslb.com",
    "acgvideo.com",
    "iqiyi.com",
    "qy.net",
    "mgtv.com",
    "hunantv.com",
    "kuaishou.com",
    "yximgs.com",
    "douyu.com",
    "huya.com",
    "ximalaya.com",
    "kugou.com",
    "kuwo.cn",
    // NetEase / Sina / Weibo / Social / Community
    "163.com",
    "126.com",
    "126.net",
    "127.net",
    "yeah.net",
    "netease.com",
    "ydstatic.com",
    "youdao.com",
    "sina.com",
    "sinaimg.cn",
    "sinajs.cn",
    "weibo.com",
    "weibocdn.com",
    "zhihu.com",
    "zhimg.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "douban.com",
    "doubanio.com",
    "sohu.com",
    "sogou.com",
    "360.cn",
    "360safe.com",
    "58.com",
    "ganji.com",
    "zhipin.com",
    "maimai.cn",
    "hupu.com",
    "nga.cn",
    "ngabbs.com",
    "taptap.com",
    "taptap.cn",
    // Hardware / OEM / Cloud / Dev
    "mi.com",
    "xiaomi.com",
    "xiaomi.net",
    "miui.com",
    "mijia.tech",
    "huawei.com",
    "huaweicloud.com",
    "hicloud.com",
    "vmall.com",
    "honor.com",
    "oppo.com",
    "heytap.com",
    "vivo.com",
    "oneplus.com",
    "meizu.com",
    "lenovo.com",
    "dji.com",
    "qiniu.com",
    "qiniucdn.com",
    "qbox.me",
    "upyun.com",
    "upaiyun.com",
    "ksyun.com",
    "ucloud.cn",
    "ctyun.cn",
    "gitee.com",
    "csdn.net",
    "juejin.cn",
    "segmentfault.com",
    "oschina.net",
    "cnblogs.com",
    "wps.cn",
    "wps.com",
    "kdocs.cn",
    "shimo.im",
    "processon.com",
    // Travel / Finance / Life / Gov
    "12306.cn",
    "ctrip.com",
    "qunar.com",
    "tuniu.com",
    "mafengwo.cn",
    "didiglobal.com",
    "didichuxing.com",
    "unionpay.com",
    "95516.com",
    "icbc.com.cn",
    "cmbchina.com",
    "ccb.com",
    "abchina.com",
    "boc.cn",
    "bankcomm.com",
    "pingan.com",
    "eastmoney.com",
    "xueqiu.com",
    "tianyancha.com",
    "qichacha.com",
    "sf-express.com",
    "zto.com",
    "yto.net.cn",
    "sto.cn",
    "yundaex.com",
    // Major CN-localized global CDNs / Services
    "icloud.com.cn",
    "apple-cloudkit.cn",
    "cdn-apple.com.cn",
    "steamcontent.com",
    "steamserver.net",
    "dl.steam.clngaa.com",
    "xz.pphimalayanrt.com",
    "msftconnecttest.com",
    "msftncsi.com",
];

// Curated APNIC China ISP / Cloud / Education IPv4 blocks (strictly CN-allocated).
const CN_IPV4_CIDRS: &[&str] = &[
    "1.0.1.0/24",
    "1.0.2.0/23",
    "1.0.8.0/21",
    "1.0.32.0/19",
    "1.2.0.0/16",
    "1.4.1.0/24",
    "1.4.2.0/23",
    "1.4.4.0/22",
    "1.4.8.0/21",
    "1.4.16.0/20",
    "1.4.32.0/19",
    "1.4.64.0/18",
    "1.12.0.0/14",
    "1.24.0.0/13",
    "1.48.0.0/15",
    "1.50.0.0/16",
    "1.56.0.0/13",
    "1.68.0.0/14",
    "1.80.0.0/13",
    "1.180.0.0/14",
    "1.184.0.0/13",
    "1.192.0.0/13",
    "1.202.0.0/15",
    "1.204.0.0/14",
    "14.16.0.0/12",
    "14.104.0.0/13",
    "14.112.0.0/12",
    "14.144.0.0/12",
    "14.208.0.0/12",
    "27.8.0.0/13",
    "27.16.0.0/12",
    "27.36.0.0/14",
    "27.40.0.0/13",
    "27.112.0.0/15",
    "27.152.0.0/13",
    "27.184.0.0/13",
    "27.200.0.0/13",
    "27.208.0.0/12",
    "36.16.0.0/12",
    "36.32.0.0/12",
    "36.48.0.0/14",
    "36.96.0.0/11",
    "36.128.0.0/10",
    "36.192.0.0/11",
    "39.64.0.0/11",
    "39.96.0.0/12",
    "39.128.0.0/10",
    "42.48.0.0/12",
    "42.80.0.0/13",
    "42.88.0.0/14",
    "42.92.0.0/15",
    "42.100.0.0/14",
    "42.120.0.0/15",
    "42.176.0.0/12",
    "42.192.0.0/12",
    "42.224.0.0/12",
    "43.128.0.0/11",
    "47.92.0.0/14",
    "47.96.0.0/12",
    "47.112.0.0/13",
    "49.64.0.0/11",
    "49.112.0.0/13",
    "58.16.0.0/13",
    "58.32.0.0/12",
    "58.48.0.0/13",
    "58.56.0.0/14",
    "58.60.0.0/14",
    "58.100.0.0/15",
    "58.128.0.0/13",
    "58.192.0.0/12",
    "58.208.0.0/12",
    "58.240.0.0/12",
    "59.32.0.0/12",
    "59.48.0.0/13",
    "59.56.0.0/13",
    "59.64.0.0/12",
    "59.108.0.0/14",
    "59.172.0.0/14",
    "60.0.0.0/11",
    "60.160.0.0/11",
    "60.192.0.0/11",
    "61.48.0.0/13",
    "61.128.0.0/10",
    "61.232.0.0/13",
    "101.64.0.0/10",
    "101.128.0.0/11",
    "101.224.0.0/11",
    "106.0.0.0/11",
    "106.32.0.0/11",
    "106.80.0.0/12",
    "106.112.0.0/12",
    "110.80.0.0/12",
    "110.152.0.0/13",
    "110.176.0.0/12",
    "110.240.0.0/12",
    "111.0.0.0/10",
    "111.112.0.0/12",
    "111.128.0.0/10",
    "111.192.0.0/10",
    "112.0.0.0/10",
    "112.64.0.0/10",
    "112.128.0.0/11",
    "112.192.0.0/11",
    "112.224.0.0/11",
    "113.0.0.0/10",
    "113.64.0.0/10",
    "113.128.0.0/11",
    "113.192.0.0/10",
    "114.64.0.0/10",
    "114.128.0.0/11",
    "114.216.0.0/13",
    "114.224.0.0/11",
    "115.148.0.0/14",
    "115.152.0.0/13",
    "115.168.0.0/13",
    "115.192.0.0/10",
    "116.0.0.0/12",
    "116.16.0.0/12",
    "116.112.0.0/12",
    "116.128.0.0/10",
    "116.192.0.0/10",
    "117.0.0.0/10",
    "117.64.0.0/10",
    "117.128.0.0/10",
    "118.64.0.0/10",
    "118.128.0.0/11",
    "118.180.0.0/14",
    "118.192.0.0/11",
    "118.248.0.0/13",
    "119.0.0.0/11",
    "119.32.0.0/11",
    "119.80.0.0/12",
    "119.96.0.0/11",
    "119.128.0.0/10",
    "120.0.0.0/10",
    "120.64.0.0/11",
    "120.128.0.0/11",
    "120.192.0.0/10",
    "121.0.0.0/11",
    "121.32.0.0/12",
    "121.48.0.0/12",
    "121.64.0.0/12",
    "121.192.0.0/10",
    "122.0.0.0/11",
    "122.64.0.0/11",
    "122.96.0.0/12",
    "122.136.0.0/13",
    "122.188.0.0/14",
    "122.192.0.0/11",
    "122.224.0.0/11",
    "123.0.0.0/11",
    "123.48.0.0/12",
    "123.64.0.0/10",
    "123.128.0.0/10",
    "123.192.0.0/11",
    "124.64.0.0/11",
    "124.112.0.0/12",
    "124.128.0.0/11",
    "124.160.0.0/12",
    "124.192.0.0/10",
    "125.32.0.0/11",
    "125.64.0.0/10",
    "139.128.0.0/10",
    "139.192.0.0/10",
    "140.205.0.0/16",
    "140.206.0.0/15",
    "140.240.0.0/12",
    "150.138.0.0/15",
    "153.0.0.0/12",
    "153.32.0.0/12",
    "171.8.0.0/13",
    "171.32.0.0/12",
    "171.80.0.0/12",
    "171.104.0.0/12",
    "171.208.0.0/12",
    "175.0.0.0/11",
    "175.40.0.0/13",
    "175.144.0.0/12",
    "175.160.0.0/12",
    "180.96.0.0/11",
    "180.128.0.0/10",
    "182.32.0.0/11",
    "182.80.0.0/12",
    "182.96.0.0/11",
    "182.128.0.0/11",
    "182.200.0.0/13",
    "182.240.0.0/12",
    "183.0.0.0/10",
    "183.64.0.0/11",
    "183.128.0.0/10",
    "183.192.0.0/10",
    "202.96.0.0/12",
    "202.112.0.0/13",
    "202.120.0.0/15",
    "210.21.0.0/16",
    "210.22.0.0/16",
    "210.25.0.0/16",
    "210.26.0.0/15",
    "210.28.0.0/14",
    "210.32.0.0/12",
    "210.72.0.0/13",
    "211.64.0.0/11",
    "211.96.0.0/12",
    "211.136.0.0/13",
    "211.144.0.0/12",
    "211.160.0.0/13",
    "218.0.0.0/10",
    "218.64.0.0/10",
    "218.192.0.0/11",
    "218.240.0.0/12",
    "219.128.0.0/11",
    "219.216.0.0/13",
    "219.224.0.0/11",
    "220.160.0.0/11",
    "220.192.0.0/11",
    "221.0.0.0/11",
    "221.128.0.0/10",
    "221.192.0.0/10",
    "222.0.0.0/10",
    "222.64.0.0/10",
    "222.128.0.0/10",
    "222.192.0.0/10",
    "223.5.5.0/24",
    "223.6.6.0/24",
    "223.64.0.0/10",
    "223.128.0.0/10",
    "223.192.0.0/10",
];

struct CompiledBuiltin {
    bytes: Vec<u8>,
    set: Arc<RuleSet>,
}

fn cn_direct_compiled() -> &'static CompiledBuiltin {
    static CELL: OnceLock<CompiledBuiltin> = OnceLock::new();
    CELL.get_or_init(|| {
        let mut builder = RrsBuilder::new();
        for suffix in LAN_SUFFIXES {
            builder
                .add_domain_suffix(suffix)
                .expect("built-in LAN suffix is valid");
        }
        for suffix in CN_DOMAIN_SUFFIXES {
            builder
                .add_domain_suffix(suffix)
                .expect("built-in CN suffix is valid");
        }
        for cidr in LAN_CIDRS {
            builder
                .add_ip_cidr(cidr)
                .expect("built-in LAN CIDR is valid");
        }
        for cidr in CN_IPV4_CIDRS {
            builder
                .add_ip_cidr(cidr)
                .expect("built-in CN IPv4 CIDR is valid");
        }
        let bytes = builder.compile().expect("built-in cn-direct compiles");
        let set = Arc::new(RuleSet::from_bytes(&bytes).expect("built-in cn-direct parses"));
        CompiledBuiltin { bytes, set }
    })
}

pub fn is_builtin_rule_set(name: &str) -> bool {
    name == BUILTIN_CN_DIRECT_SET
}

pub fn builtin_rule_set(name: &str) -> Option<Arc<RuleSet>> {
    match name {
        BUILTIN_CN_DIRECT_SET => Some(cn_direct_compiled().set.clone()),
        _ => None,
    }
}

pub fn builtin_rule_set_bytes(name: &str) -> Option<&'static [u8]> {
    match name {
        BUILTIN_CN_DIRECT_SET => Some(&cn_direct_compiled().bytes),
        _ => None,
    }
}

pub fn builtin_rule_set_summaries() -> Vec<Value> {
    let stats = cn_direct_compiled().set.stats();
    vec![json!({
        "name": BUILTIN_CN_DIRECT_SET,
        "builtin": true,
        "description": "内置：局域网与中国大陆域名 / IP 段直连",
        "bytes": stats.total_bytes,
        "memoryBytes": stats.memory_bytes,
        "exactDomains": stats.exact_domains,
        "domainSuffixes": stats.domain_suffixes,
        "domainKeywords": stats.domain_keywords,
        "ipv4Ranges": stats.ipv4_ranges,
        "ipv6Ranges": stats.ipv6_ranges,
        "portRanges": stats.port_ranges,
    })]
}

pub fn builtin_rule_profiles() -> Vec<Value> {
    vec![json!({
        "id": BUILTIN_CN_DIRECT_PROFILE,
        "name": "中国直连 · 外部代理",
        "builtin": true,
        "description": "局域网与中国流量全部走直连，其余外部流量全部走代理",
        "rules": [
            {"type": "RULE-SET", "payload": BUILTIN_CN_DIRECT_SET, "target": "DIRECT"},
            {"type": "MATCH", "payload": "", "target": "GLOBAL"},
        ],
    })]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks::Host;
    use std::net::IpAddr;

    #[test]
    fn builtin_cn_direct_matches_cn_and_lan_but_not_overseas() {
        let set = builtin_rule_set(BUILTIN_CN_DIRECT_SET).unwrap();
        assert!(set.matches(&Host::Domain("www.baidu.com".into()), 443));
        assert!(set.matches(&Host::Domain("api.bilibili.com".into()), 443));
        assert!(set.matches(&Host::Domain("foo.example.cn".into()), 443));
        assert!(set.matches(&Host::Domain("router.lan".into()), 80));
        assert!(set.matches(&Host::Ip("192.168.1.1".parse::<IpAddr>().unwrap()), 80));
        assert!(set.matches(&Host::Ip("114.114.114.114".parse::<IpAddr>().unwrap()), 53));
        assert!(set.matches(&Host::Ip("223.5.5.5".parse::<IpAddr>().unwrap()), 53));
        assert!(set.matches(&Host::Ip("fe80::1".parse::<IpAddr>().unwrap()), 80));

        // Overseas domains and IPs must NOT match cn-direct so they go to proxy.
        assert!(!set.matches(&Host::Domain("www.google.com".into()), 443));
        assert!(!set.matches(&Host::Domain("github.com".into()), 443));
        assert!(!set.matches(&Host::Domain("chatgpt.com".into()), 443));
        assert!(!set.matches(&Host::Ip("8.8.8.8".parse::<IpAddr>().unwrap()), 53));
        assert!(!set.matches(&Host::Ip("1.1.1.1".parse::<IpAddr>().unwrap()), 53));
    }
}
