#include "identity.h"
_Static_assert(sizeof(mlv_application_unsigned)==840+40*MLV_SAFARI_RESOURCES,"unsigned application ABI");
_Static_assert(offsetof(mlv_application_unsigned,safari)==440,"unsigned application Safari ABI");
_Static_assert(offsetof(mlv_application_unsigned,provider)==520+40*MLV_SAFARI_RESOURCES,"unsigned application Provider ABI");
_Static_assert(sizeof(mlv_identity_expected)==232,"expected identity ABI");
_Static_assert(offsetof(mlv_identity_expected,bytes)==192,"expected length ABI");
_Static_assert(sizeof(mlv_identity_slice)==32,"slice ABI");
_Static_assert(sizeof(mlv_identity_observation)==112,"observation ABI");
_Static_assert(sizeof(mlv_identity_build_input)==40,"unsigned build input ABI");
_Static_assert(sizeof(mlv_review_expected)==544,"review bundle input ABI");
_Static_assert(sizeof(mlv_review_unsigned)==120,"unsigned review bundle input ABI");
_Static_assert(sizeof(mlv_provider_expected)==8752,"provider bundle input ABI");
_Static_assert(offsetof(mlv_provider_expected,locales)==392,"provider locales ABI");
_Static_assert(offsetof(mlv_provider_expected,pins_bytes)==556,"provider pin bytes ABI");
_Static_assert(sizeof(mlv_provider_unsigned)==320,"unsigned provider ABI");
_Static_assert(offsetof(mlv_provider_unsigned,locales)==120,"unsigned provider locales ABI");
_Static_assert(offsetof(mlv_provider_unsigned,profile)==280,"unsigned provider profile ABI");
_Static_assert(sizeof(mlv_safari_expected)==16704+40*MLV_SAFARI_RESOURCES,"Safari bundle input ABI");
_Static_assert(offsetof(mlv_safari_expected,resources)==312,"Safari resources ABI");
_Static_assert(offsetof(mlv_safari_expected,pins_bytes)==316+40*MLV_SAFARI_RESOURCES,"Safari pins ABI");
_Static_assert(sizeof(mlv_safari_unsigned)==80+40*MLV_SAFARI_RESOURCES,"unsigned Safari ABI");
_Static_assert(offsetof(mlv_safari_unsigned,resources)==80,"unsigned Safari resources ABI");
_Static_assert(sizeof(mlv_application_expected)==26256+40*MLV_SAFARI_RESOURCES,"application bundle ABI");
_Static_assert(offsetof(mlv_application_expected,safari)==672,"application Safari ABI");
_Static_assert(offsetof(mlv_application_expected,provider)==17376+40*MLV_SAFARI_RESOURCES,"application Provider ABI");
_Static_assert(offsetof(mlv_application_expected,root_agent_pins)==26128+40*MLV_SAFARI_RESOURCES,"application selected Agent expectation ABI");
_Static_assert(sizeof(mlv_installed_application_expected)==816,"installed application ABI");
_Static_assert(offsetof(mlv_installed_application_expected,selected_agent)==796,"installed selected Agent ABI");
size_t mlv_identity_expected_size(void){return sizeof(mlv_identity_expected);}
size_t mlv_identity_expected_bytes_offset(void){return offsetof(mlv_identity_expected,bytes);}
size_t mlv_identity_observation_size(void){return sizeof(mlv_identity_observation);}
