pub mod auth;
#[cfg(target_os = "linux")]
mod container_archive_preflight;
mod container_deployment_policy;
pub mod contract;
mod dial_probe;
pub mod first_boot;
pub mod home_network;
mod http_transport;
#[cfg(any(target_os = "linux", test))]
pub mod management_lan;
pub mod native_application_review;
pub mod native_application_runtime;
pub mod native_applications;
#[cfg(target_os = "linux")]
pub mod native_network_services;
pub mod network_access;
pub mod network_config_snapshot_store;
pub mod network_control;
pub mod network_gateway;
pub mod network_ports;
pub mod network_role_executor;
pub mod network_role_pending_store;
pub mod network_role_recovery;
pub mod network_role_store;
pub mod network_role_supervisor;
pub mod network_role_transaction;
pub mod network_role_transaction_store;
pub mod network_uplinks;
pub mod openwrt_home_network_candidate;
pub mod openwrt_home_network_transaction;
pub mod openwrt_multi_uplink_candidate;
pub mod openwrt_multi_uplink_plan;
pub mod openwrt_multi_uplink_transaction;
pub mod openwrt_network_access_candidate;
pub mod openwrt_network_access_transaction;
pub mod openwrt_network_candidate;
pub mod openwrt_network_plan;
pub mod openwrt_single_wan_transaction;
mod openwrt_uci;
#[cfg(target_os = "linux")]
pub mod package_activation;
pub mod package_artifacts;
#[cfg(target_os = "linux")]
pub mod package_backup;
#[cfg(target_os = "linux")]
mod package_backup_attributes;
pub mod package_backup_budget;
#[cfg(target_os = "linux")]
mod package_backup_flags;
#[cfg(target_os = "linux")]
mod package_bounded_json;
#[cfg(target_os = "linux")]
pub mod package_candidate_apk;
#[cfg(target_os = "linux")]
pub mod package_candidate_bundle;
#[cfg(target_os = "linux")]
pub mod package_candidate_diagnostics;
#[cfg(target_os = "linux")]
pub mod package_candidate_entry;
#[cfg(target_os = "linux")]
pub mod package_candidate_execution;
#[cfg(target_os = "linux")]
mod package_candidate_hooks;
#[cfg(target_os = "linux")]
pub mod package_candidate_inputs;
#[cfg(target_os = "linux")]
pub mod package_candidate_materials;
#[cfg(target_os = "linux")]
pub mod package_candidate_native;
#[cfg(target_os = "linux")]
pub mod package_candidate_parent;
#[cfg(target_os = "linux")]
pub mod package_candidate_prepare;
#[cfg(target_os = "linux")]
pub mod package_candidate_profile;
#[cfg(target_os = "linux")]
pub mod package_candidate_resources;
#[cfg(target_os = "linux")]
pub mod package_candidate_runtime;
#[cfg(target_os = "linux")]
mod package_candidate_script_exec;
#[cfg(target_os = "linux")]
pub mod package_candidate_script_policy;
#[cfg(target_os = "linux")]
mod package_candidate_script_seals;
#[cfg(target_os = "linux")]
mod package_candidate_selectors;
#[cfg(target_os = "linux")]
pub mod package_candidate_service;
#[cfg(target_os = "linux")]
mod package_candidate_shell;
#[cfg(target_os = "linux")]
pub mod package_candidate_state;
#[cfg(target_os = "linux")]
pub mod package_candidate_storage;
#[cfg(target_os = "linux")]
pub mod package_candidate_tree;
#[cfg(target_os = "linux")]
pub mod package_candidate_worker;
#[cfg(target_os = "linux")]
pub mod package_command;
#[cfg(target_os = "linux")]
pub mod package_coordinator;
#[cfg(target_os = "linux")]
mod package_dispatch_execution;
#[cfg(target_os = "linux")]
pub mod package_dispatch_task;
#[cfg(target_os = "linux")]
pub mod package_dispatch_transport;
#[cfg(target_os = "linux")]
pub mod package_file_publication;
pub mod package_footprint;
#[cfg(target_os = "linux")]
pub mod package_guardian_client;
#[cfg(target_os = "linux")]
mod package_inherited_handles;
pub mod package_installed_scope;
pub mod package_inventory;
#[cfg(target_os = "linux")]
pub mod package_managed_rpcd;
pub mod package_metadata;
#[cfg(target_os = "linux")]
pub mod package_native_lock;
pub mod package_plan_review;
#[cfg(any(target_os = "linux", test))]
mod package_policy_canonical;
pub mod package_preflight;
#[cfg(all(test, target_os = "linux"))]
mod package_preparation_heap_tests;
mod package_preview;
pub mod package_recovery;
#[cfg(target_os = "linux")]
pub mod package_recovery_inputs;
pub mod package_script_policy;
pub mod package_service_state;
pub mod package_submission;
#[cfg(target_os = "linux")]
pub mod package_task_queue;
pub mod package_transaction;
pub mod package_transaction_budget;
#[cfg(target_os = "linux")]
pub mod package_transaction_store;
#[cfg(target_os = "linux")]
pub mod package_workload;
#[cfg(target_os = "linux")]
pub mod package_workload_guardian;
#[cfg(target_os = "linux")]
pub mod package_workload_handoff;
#[cfg(target_os = "linux")]
pub mod package_workspace_image;
#[cfg(target_os = "linux")]
pub mod package_workspace_mount;
#[cfg(target_os = "linux")]
pub mod package_workspace_prepare;
#[cfg(target_os = "linux")]
pub mod package_workspace_recovery;
#[cfg(target_os = "linux")]
pub mod package_workspace_registry;
pub mod provider;
#[cfg(any(target_os = "linux", test))]
mod ext4_resize;
pub mod server;
mod storage_file_policy;
#[cfg(any(target_os = "linux", test))]
pub mod storage_repartition;
#[cfg(target_os = "linux")]
pub mod maintenance_boot;
#[cfg(target_os = "linux")]
mod maintenance_engine;
#[cfg(target_os = "linux")]
mod system_mutation;
mod system_locale;
pub mod system_observability;
pub mod system_update;
pub mod system_update_bundle;
#[cfg(target_os = "linux")]
pub mod system_update_install;
pub mod uplink_runtime;
mod uplink_settings;

#[cfg(all(test, target_os = "linux"))]
#[path = "package_snapshot_loop_memory_tests.rs"]
mod package_snapshot_loop_memory_tests;
