#include "core/trust/pe_marker.hpp"

#include "core/build_watermark.generated.hpp"

#pragma section(".oreo", read)
extern "C" __declspec(allocate(".oreo")) const char kOreoSectionMarker[] =
    "OREO|brand=" OREO_BRAND_ID_STR "|build=" OREO_BUILD_ID_STR "|commit=" OREO_COMMIT_STR
    "|src=" OREO_SOURCE_HASH_STR;

namespace PeMarker
{
void Touch()
{
    volatile char sink = kOreoSectionMarker[0];
    (void)sink;
}

const char* MarkerData()
{
    return kOreoSectionMarker;
}
} // namespace PeMarker
