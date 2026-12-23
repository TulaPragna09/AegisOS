# Include in device/product Makefile (e.g., build/target/product/base_system.mk or
# device/google/cuttlefish/vsoc_x86_64/phone/aosp_cf.mk) after verifying branch paths.

PRODUCT_PACKAGES += \
    AegisClient \
    privapp-permissions-aegis.xml \
    aegis_url_phishing_model \
    aegis_sms_phishing_model \
    aegis_app_risk_model
