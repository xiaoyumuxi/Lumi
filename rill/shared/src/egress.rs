//! Both clients expose only these fields from a user-requested lookup.
use serde_json::{Value, json};
use std::net::IpAddr;

pub const LIMIT: usize = 16 * 1024;
pub const URL: &str = "https://api.ip.sb/geoip";

pub fn parse(raw: &[u8]) -> Result<Value, &'static str> {
    let error = "出口信息响应无效";
    if raw.len() > LIMIT {
        return Err(error);
    }
    let v: Value = serde_json::from_slice(raw).map_err(|_| error)?;
    let ip: IpAddr = v["ip"].as_str().ok_or(error)?.parse().map_err(|_| error)?;
    let mut out = json!({"ip":ip.to_string(),"asn":v["asn"].as_u64()});
    for key in [
        "country_code",
        "country",
        "city",
        "region",
        "isp",
        "organization",
        "timezone",
    ] {
        if let Some(s) = v[key]
            .as_str()
            .filter(|s| s.len() <= 160 && !s.chars().any(char::is_control))
        {
            out[key] = json!(s);
        }
    }
    if let (Some(lat), Some(lon)) = (v["latitude"].as_f64(), v["longitude"].as_f64())
        && lat.abs() <= 90.
        && lon.abs() <= 180.
    {
        out["coordinates"] = json!(format!("{lat:.2}, {lon:.2}"));
    }
    Ok(out)
}

#[test]
fn only_valid_bounded_egress_metadata_is_returned() {
    let v =
        parse(br#"{"ip":"2001:db8::1","asn":64500,"latitude":1.234,"longitude":-3,"extra":42}"#)
            .unwrap();
    assert!(v.get("extra").is_none());
    assert_eq!(v["coordinates"], "1.23, -3.00");
    assert!(parse(br#"{"ip":"unknown"}"#).is_err());
    assert!(parse(&[b' '; LIMIT + 1]).is_err());
}
