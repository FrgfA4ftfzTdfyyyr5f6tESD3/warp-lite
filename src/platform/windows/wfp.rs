#![cfg(windows)]

use std::ffi::OsStr;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const PROVIDER_KEY: GUID = GUID {
    data1: 0x7761_7270,
    data2: 0x6c69,
    data3: 0x7465,
    data4: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
};

const SUBLAYER_KEY: GUID = GUID {
    data1: 0x7761_7270,
    data2: 0x6c69,
    data3: 0x7465,
    data4: [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
};

/// Dynamic WFP DNS-leak guard.
/// Windows automatically cleans up all filters when the handle is closed or the process exits.
pub struct WfpDnsGuard {
    session: HANDLE,
}

unsafe impl Send for WfpDnsGuard {}
unsafe impl Sync for WfpDnsGuard {}

impl Drop for WfpDnsGuard {
    fn drop(&mut self) {
        if !self.session.is_null() {
            unsafe {
                FwpmEngineClose0(self.session);
            }
            self.session = ptr::null_mut();
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn make_weight(weight: u8) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 { uint8: weight },
    }
}

impl WfpDnsGuard {
    /// Installs dynamic WFP rules blocking port-53/853 DNS traffic except to `allowed_dns` on `tun_luid` and `warp-lite.exe`.
    pub fn enable(allowed_dns: &[IpAddr], tun_luid: u64) -> Result<Self, String> {
        unsafe {
            let mut session_name = to_wide_null("warp-lite");
            let mut session_desc = to_wide_null("warp-lite dynamic DNS leak guard");

            let session_info = FWPM_SESSION0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: session_name.as_mut_ptr(),
                    description: session_desc.as_mut_ptr(),
                },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                txnWaitTimeoutInMSec: u32::MAX,
                ..std::mem::zeroed()
            };

            let mut session: HANDLE = ptr::null_mut();
            let status = FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session_info,
                &mut session,
            );
            if status != 0 {
                return Err(format!("FwpmEngineOpen0 failed: 0x{status:08X}"));
            }

            let guard = Self { session };
            let status = FwpmTransactionBegin0(guard.session, 0);
            if status != 0 {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{status:08X}"));
            }

            match guard.install_rules(allowed_dns, tun_luid) {
                Ok(()) => {
                    let commit_status = FwpmTransactionCommit0(guard.session);
                    if commit_status != 0 {
                        let _ = FwpmTransactionAbort0(guard.session);
                        return Err(format!(
                            "FwpmTransactionCommit0 failed: 0x{commit_status:08X}"
                        ));
                    }
                    Ok(guard)
                }
                Err(e) => {
                    let _ = FwpmTransactionAbort0(guard.session);
                    Err(e)
                }
            }
        }
    }

    unsafe fn install_rules(&self, allowed_dns: &[IpAddr], tun_luid: u64) -> Result<(), String> {
        unsafe {
            let mut p_name = to_wide_null("warp-lite");
            let mut p_desc = to_wide_null("warp-lite WFP provider");
            let provider = FWPM_PROVIDER0 {
                providerKey: PROVIDER_KEY,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: p_name.as_mut_ptr(),
                    description: p_desc.as_mut_ptr(),
                },
                ..std::mem::zeroed()
            };
            let status = FwpmProviderAdd0(self.session, &provider, ptr::null_mut());
            if status != 0 {
                return Err(format!("FwpmProviderAdd0 failed: 0x{status:08X}"));
            }

            let mut s_name = to_wide_null("warp-lite filters");
            let mut s_desc = to_wide_null("DNS leak protection filters");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER_KEY,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: s_name.as_mut_ptr(),
                    description: s_desc.as_mut_ptr(),
                },
                providerKey: &PROVIDER_KEY as *const _ as *mut _,
                weight: u16::MAX,
                ..std::mem::zeroed()
            };
            let status = FwpmSubLayerAdd0(self.session, &sublayer, ptr::null_mut());
            if status != 0 {
                return Err(format!("FwpmSubLayerAdd0 failed: 0x{status:08X}"));
            }

            self.permit_self_exe(15)?;
            self.block_all_dns(14)?;
            self.permit_dns_servers(allowed_dns, tun_luid, 15)?;
            Ok(())
        }
    }

    unsafe fn add_filter(
        &self,
        name: &str,
        layer: GUID,
        weight: u8,
        action_type: FWP_ACTION_TYPE,
        flags: u32,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        unsafe {
            let mut wname = to_wide_null(name);
            let mut wdesc = to_wide_null("");
            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: wname.as_mut_ptr(),
                    description: wdesc.as_mut_ptr(),
                },
                providerKey: &PROVIDER_KEY as *const _ as *mut _,
                layerKey: layer,
                subLayerKey: SUBLAYER_KEY,
                weight: make_weight(weight),
                flags,
                numFilterConditions: conditions.len() as u32,
                filterCondition: if conditions.is_empty() {
                    ptr::null_mut()
                } else {
                    conditions.as_ptr() as *mut _
                },
                action: FWPM_ACTION0 {
                    r#type: action_type,
                    ..std::mem::zeroed()
                },
                ..std::mem::zeroed()
            };

            let mut filter_id = 0u64;
            let status = FwpmFilterAdd0(self.session, &filter, ptr::null_mut(), &mut filter_id);
            if status != 0 {
                return Err(format!("FwpmFilterAdd0({name}) failed: 0x{status:08X}"));
            }
            Ok(())
        }
    }

    unsafe fn permit_self_exe(&self, weight: u8) -> Result<(), String> {
        unsafe {
            let exe_path =
                std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
            let exe_wide = to_wide_null(&exe_path.to_string_lossy());

            let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
            let status = FwpmGetAppIdFromFileName0(exe_wide.as_ptr(), &mut app_id);
            if status != 0 {
                return Err(format!("FwpmGetAppIdFromFileName0 failed: 0x{status:08X}"));
            }

            let conditions = [FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                },
            }];

            let layers = [
                ("Permit warp-lite out v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                ("Permit warp-lite in v4", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
                ("Permit warp-lite out v6", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
                ("Permit warp-lite in v6", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
            ];

            let mut res = Ok(());
            for (name, layer) in layers {
                if let Err(e) = self.add_filter(
                    name,
                    layer,
                    weight,
                    FWP_ACTION_PERMIT,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    &conditions,
                ) {
                    res = Err(e);
                    break;
                }
            }

            FwpmFreeMemory0(&mut app_id as *mut _ as *mut _);
            res
        }
    }

    unsafe fn block_all_dns(&self, weight: u8) -> Result<(), String> {
        unsafe {
            let deny_conditions = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 853 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP },
                    },
                },
            ];

            let layers = [
                ("Block DNS out v4", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                ("Block DNS in v4", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
                ("Block DNS out v6", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
                ("Block DNS in v6", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
            ];

            for (name, layer) in layers {
                self.add_filter(name, layer, weight, FWP_ACTION_BLOCK, 0, &deny_conditions)?;
            }
            Ok(())
        }
    }

    unsafe fn permit_dns_servers(
        &self,
        allowed_dns: &[IpAddr],
        tun_luid: u64,
        weight: u8,
    ) -> Result<(), String> {
        unsafe {
            let mut luid_storage = tun_luid;
            let base_conditions = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint64: &mut luid_storage as *mut u64,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_UDP },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP },
                    },
                },
            ];

            let mut cond_v4 = base_conditions.to_vec();
            let mut cond_v6 = base_conditions.to_vec();
            let mut v6_storage: Vec<FWP_BYTE_ARRAY16> = Vec::new();

            for ip in allowed_dns {
                match ip {
                    IpAddr::V4(v4) => {
                        let ip_u32 = u32::from_be_bytes(v4.octets());
                        cond_v4.push(FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: ip_u32 },
                            },
                        });
                    }
                    IpAddr::V6(v6) => {
                        v6_storage.push(FWP_BYTE_ARRAY16 {
                            byteArray16: v6.octets(),
                        });
                    }
                }
            }

            for addr in &v6_storage {
                cond_v6.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_ARRAY16_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteArray16: addr as *const _ as *mut _,
                        },
                    },
                });
            }

            if cond_v4.len() > base_conditions.len() {
                self.add_filter(
                    "Allow DNS out v4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    weight,
                    FWP_ACTION_PERMIT,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    &cond_v4,
                )?;
                self.add_filter(
                    "Allow DNS in v4",
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    weight,
                    FWP_ACTION_PERMIT,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    &cond_v4,
                )?;
            }

            if cond_v6.len() > base_conditions.len() {
                self.add_filter(
                    "Allow DNS out v6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    weight,
                    FWP_ACTION_PERMIT,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    &cond_v6,
                )?;
                self.add_filter(
                    "Allow DNS in v6",
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    weight,
                    FWP_ACTION_PERMIT,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    &cond_v6,
                )?;
            }

            Ok(())
        }
    }
}
