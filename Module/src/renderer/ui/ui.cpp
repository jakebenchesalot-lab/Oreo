#include "renderer/ui/ui.hpp"

#include "client/env/hooks/hooks.hpp"
#include "client/env/libs/drawing/drawing.hpp"
#include "client/env/libs/misc/misc.hpp"
#include "client/env/libs/script/script.hpp"
#include "core/autoexec/autoexec.hpp"
#include "core/diagnostics/log.hpp"
#include "core/embed/embedded_scripts.hpp"
#include "core/emulator/emu_bridge.hpp"
#include "core/features/feature_gates.hpp"
#include "core/globals.hpp"
#include "core/instances/instance_manager.hpp"
#include "core/mcp/mcp_server.hpp"
#include "core/module_info.hpp"
#include "core/remotespy/remotespy.hpp"
#include "core/roblox/offsets/client.hpp"
#include "core/saveinstance_config.hpp"
#include "core/scheduler/scheduler.hpp"
#include "core/updater/updater.hpp"
#include "renderer/anti_afk.hpp"
#include "renderer/graphics.hpp"
#include "renderer/ui/blaze_theme.hpp"
#include "renderer/ui/explorer_scan.hpp"

#include <Windows.h>

#include <shellapi.h>
#include <winhttp.h>
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "winhttp.lib")

#include <commdlg.h>
#include <cpr/cpr.h>
#include <imgui/addons/imgui_notify.h>
#include <imgui/imgui.h>
#include <imgui/imgui_internal.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

std::deque<module::core::graphics::ui::ui_instruction_t> module::core::graphics::ui::ui_queue;
std::mutex module::core::graphics::ui::ui_queue_mutex;

namespace
{
bool ui_panel_shown()
{
    // The in-client panel is removed; only external UI overlays render.
    return false;
}

float ui_dpi_scale_value()
{
    return std::atomic_ref<float>(module::core::graphics::c_graphics::dpi_scale).load(std::memory_order_acquire);
}

constexpr int kSnapKeys = 512;
uint64_t g_keysDown[kSnapKeys / 64] = {};
uint64_t g_keysPressed[kSnapKeys / 64] = {};
uint64_t g_keysReleased[kSnapKeys / 64] = {};
uint64_t g_keysRepeated[kSnapKeys / 64] = {};
std::atomic<float> g_availX{0.f}, g_availY{0.f};
std::atomic<float> g_cursorX{0.f}, g_cursorY{0.f};
std::atomic<float> g_cursorScreenX{0.f}, g_cursorScreenY{0.f};
std::atomic<int> g_keyGeneration{0};
std::atomic<bool> g_mouseState[5][5]; // [kind][button]

bool bit_get(const uint64_t* bits, int key)
{
    if (key < 0 || key >= kSnapKeys)
        return false;
    return (bits[key / 64] >> (key % 64)) & 1u;
}

bool key_query(const uint64_t* bits, int key)
{
    // Torn reads across a snapshot are harmless: a key state is one bit and
    // the generation retry below settles the frame boundary.
    const int before = g_keyGeneration.load(std::memory_order_acquire);
    const bool v = bit_get(bits, key);
    const int after = g_keyGeneration.load(std::memory_order_acquire);
    if (before == after)
        return v;
    return bit_get(bits, key);
}
} // namespace

void module::core::graphics::ui::snapshot_lua_frame_state()
{
    using namespace ImGui;
    ImGuiIO& io = GetIO();
    uint64_t down[kSnapKeys / 64] = {};
    uint64_t repeated[kSnapKeys / 64] = {};
    int keyCount = ImGuiKey_COUNT;
    if (keyCount > kSnapKeys)
        keyCount = kSnapKeys;
    for (int i = 0; i < keyCount; ++i)
    {
        bool isDown = io.KeysDown[i];
        if (i < ImGuiKey_KeysData_SIZE)
            isDown = isDown || io.KeysData[i].Down;
        if (isDown)
        {
            down[i / 64] |= 1ull << (i % 64);
            // Same repeat logic the ImGui API exposes (key-repeat delay/rate).
            // Only query keys that are actually down: calling IsKeyPressed for
            // every one of the ~512 slots each frame was wasted work.
            if (ImGui::IsKeyPressed(i, true))
                repeated[i / 64] |= 1ull << (i % 64);
        }
    }
    g_keyGeneration.fetch_add(1, std::memory_order_acq_rel);
    for (int i = 0; i < kSnapKeys / 64; ++i)
    {
        g_keysPressed[i] = down[i] & ~g_keysDown[i];
        g_keysReleased[i] = ~down[i] & g_keysDown[i];
        g_keysRepeated[i] = repeated[i];
        g_keysDown[i] = down[i];
    }
    g_keyGeneration.fetch_add(1, std::memory_order_acq_rel);
    for (int b = 0; b < 5; ++b)
    {
        g_mouseState[0][b].store(ImGui::IsMouseDown(b), std::memory_order_relaxed);
        g_mouseState[1][b].store(ImGui::IsMouseClicked(b), std::memory_order_relaxed);
        g_mouseState[2][b].store(ImGui::IsMouseReleased(b), std::memory_order_relaxed);
        g_mouseState[3][b].store(ImGui::IsMouseDoubleClicked(b), std::memory_order_relaxed);
        g_mouseState[4][b].store(ImGui::IsMouseDragging(b), std::memory_order_relaxed);
    }
}

void module::core::graphics::ui::snapshot_lua_window_state()
{
    using namespace ImGui;
    const ImVec2 avail = GetContentRegionAvail();
    const ImVec2 cursor = GetCursorPos();
    const ImVec2 screen = GetCursorScreenPos();
    g_availX.store(avail.x, std::memory_order_relaxed);
    g_availY.store(avail.y, std::memory_order_relaxed);
    g_cursorX.store(cursor.x, std::memory_order_relaxed);
    g_cursorY.store(cursor.y, std::memory_order_relaxed);
    g_cursorScreenX.store(screen.x, std::memory_order_relaxed);
    g_cursorScreenY.store(screen.y, std::memory_order_relaxed);
}

module::core::graphics::ui::TextureResolverFn module::core::graphics::ui::resolve_texture_ref = nullptr;

namespace
{
std::mutex g_popupMutex;
std::unordered_map<std::string, bool> g_popupOpen;
std::unordered_map<std::string, uint32_t> g_ids;
float g_styleColors[ImGuiCol_COUNT][4] = {};
std::unordered_map<std::string, std::string> g_payloads;
std::unordered_map<std::string, std::pair<float, float>> g_textSizes;
std::mutex g_itemMutex;
struct ItemState
{
    float minX = 0.f, minY = 0.f, maxX = 0.f, maxY = 0.f;
    uint8_t hover = 0, active = 0, clicked = 0, edited = 0, focused = 0, visible = 0;
    uint8_t activated = 0, deactivated = 0, deactivatedAfterEdit = 0, toggledOpen = 0;
};
std::unordered_map<std::string, std::vector<ItemState>> g_items;
struct WindowState
{
    bool focused = false;
    bool hovered = false;
    bool appearing = false;
    bool collapsed = false;
};
std::unordered_map<std::string, WindowState> g_windowState;
std::atomic<int> g_mouseCursor{0};
std::atomic<float> g_fontSize{0.f};
std::atomic<float> g_textLineHeight{0.f};
std::atomic<float> g_winPosX{0.f}, g_winPosY{0.f}, g_winW{0.f}, g_winH{0.f};
std::atomic<float> g_scrollX{0.f}, g_scrollY{0.f};
std::atomic<float> g_contentMaxX{0.f}, g_contentMaxY{0.f}, g_cursorStartX{0.f}, g_cursorStartY{0.f};
std::atomic<float> g_scrollMaxX{0.f}, g_scrollMaxY{0.f};
std::atomic<float> g_frameH{0.f}, g_frameHS{0.f}, g_textLineSpacing{0.f};
std::atomic<int> g_anyItem[3];
} // namespace

bool module::core::graphics::ui::lua_any_item(int which)
{
    if (which < 0 || which > 2)
        return false;
    return g_anyItem[which].load(std::memory_order_relaxed) != 0;
}

void module::core::graphics::ui::lua_frame_metrics(float& frameHeight, float& frameHeightSpacing,
                                                   float& textLineSpacing)
{
    frameHeight = g_frameH.load(std::memory_order_relaxed);
    frameHeightSpacing = g_frameHS.load(std::memory_order_relaxed);
    textLineSpacing = g_textLineSpacing.load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_window_metrics(float& contentMaxX, float& contentMaxY, float& cursorStartX,
                                                    float& cursorStartY, float& scrollMaxX, float& scrollMaxY)
{
    contentMaxX = g_contentMaxX.load(std::memory_order_relaxed);
    contentMaxY = g_contentMaxY.load(std::memory_order_relaxed);
    cursorStartX = g_cursorStartX.load(std::memory_order_relaxed);
    cursorStartY = g_cursorStartY.load(std::memory_order_relaxed);
    scrollMaxX = g_scrollMaxX.load(std::memory_order_relaxed);
    scrollMaxY = g_scrollMaxY.load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_window_pos(float& x, float& y)
{
    x = g_winPosX.load(std::memory_order_relaxed);
    y = g_winPosY.load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_window_size(float& w, float& h)
{
    w = g_winW.load(std::memory_order_relaxed);
    h = g_winH.load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_scroll_pos(float& x, float& y)
{
    x = g_scrollX.load(std::memory_order_relaxed);
    y = g_scrollY.load(std::memory_order_relaxed);
}

bool module::core::graphics::ui::lua_window_focused(const char* window)
{
    std::lock_guard<std::mutex> lock(g_itemMutex);
    auto it = window ? g_windowState.find(window) : g_windowState.end();
    return it != g_windowState.end() && it->second.focused;
}

bool module::core::graphics::ui::lua_window_hovered(const char* window)
{
    std::lock_guard<std::mutex> lock(g_itemMutex);
    auto it = window ? g_windowState.find(window) : g_windowState.end();
    return it != g_windowState.end() && it->second.hovered;
}

bool module::core::graphics::ui::lua_window_appearing(const char* window)
{
    std::lock_guard<std::mutex> lock(g_itemMutex);
    auto it = window ? g_windowState.find(window) : g_windowState.end();
    return it != g_windowState.end() && it->second.appearing;
}

bool module::core::graphics::ui::lua_window_collapsed(const char* window)
{
    std::lock_guard<std::mutex> lock(g_itemMutex);
    auto it = window ? g_windowState.find(window) : g_windowState.end();
    return it != g_windowState.end() && it->second.collapsed;
}

int module::core::graphics::ui::lua_mouse_cursor()
{
    return g_mouseCursor.load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_item_rect(const char* window, int ordinal, float& minX, float& minY, float& maxX,
                                               float& maxY)
{
    minX = minY = maxX = maxY = 0.f;
    if (!window || ordinal < 1)
        return;
    std::lock_guard<std::mutex> lock(g_itemMutex);
    auto it = g_items.find(window);
    if (it == g_items.end() || ordinal > (int)it->second.size())
        return;
    const ItemState& r = it->second[ordinal - 1];
    minX = r.minX;
    minY = r.minY;
    maxX = r.maxX;
    maxY = r.maxY;
}

int module::core::graphics::ui::lua_item_flag(const char* window, int ordinal, int which)
{
    if (!window || ordinal < 1)
        return 0;
    std::lock_guard<std::mutex> lock(g_itemMutex);
    auto it = g_items.find(window);
    if (it == g_items.end() || ordinal > (int)it->second.size())
        return 0;
    const ItemState& r = it->second[ordinal - 1];
    switch (which)
    {
    case 0:
        return r.hover;
    case 1:
        return r.active;
    case 2:
        return r.clicked;
    case 3:
        return r.edited;
    case 4:
        return r.focused;
    case 5:
        return r.visible;
    case 6:
        return r.activated;
    case 7:
        return r.deactivated;
    case 8:
        return r.deactivatedAfterEdit;
    case 9:
        return r.toggledOpen;
    default:
        return 0;
    }
}

float module::core::graphics::ui::lua_font_size()
{
    return g_fontSize.load(std::memory_order_relaxed);
}

float module::core::graphics::ui::lua_text_line_height()
{
    return g_textLineHeight.load(std::memory_order_relaxed);
}

namespace
{
struct TableState
{
    int columnCount = 0;
    int currentColumn = -1;
    int rowIndex = -1;
    int columnFlags = 0;
    std::vector<std::string> columnNames;
    std::vector<int> columnFlagsList;
};
std::mutex g_tableStateMutex;
std::unordered_map<std::string, TableState> g_tableState;
TableState table_state_copy(const char* window)
{
    if (!window)
        return {};
    std::lock_guard<std::mutex> lock(g_tableStateMutex);
    auto it = g_tableState.find(window);
    return it == g_tableState.end() ? TableState{} : it->second;
}
} // namespace

int module::core::graphics::ui::lua_table_column_count(const char* window)
{
    return table_state_copy(window).columnCount;
}

int module::core::graphics::ui::lua_table_column_index(const char* window)
{
    return table_state_copy(window).currentColumn + 1;
}

int module::core::graphics::ui::lua_table_row_index(const char* window)
{
    return table_state_copy(window).rowIndex;
}

int module::core::graphics::ui::lua_table_column_flags(const char* window, int column)
{
    const TableState st = table_state_copy(window);
    if (column > 0 && column <= (int)st.columnFlagsList.size())
        return st.columnFlagsList[column - 1];
    return st.columnFlags;
}

int module::core::graphics::ui::lua_table_column_name(const char* window, int column, char* out, size_t outSize)
{
    if (!out || outSize == 0)
        return 0;
    out[0] = '\0';
    const TableState state = table_state_copy(window);
    if (column < 1 || column > (int)state.columnNames.size())
        return 0;
    const std::string& name = state.columnNames[column - 1];
    strncpy_s(out, outSize, name.c_str(), _TRUNCATE);
    return (int)name.size();
}

bool module::core::graphics::ui::lua_item_hovered(const char* window, int ordinal)
{
    return lua_item_flag(window, ordinal, 0) != 0;
}

bool module::core::graphics::ui::lua_popup_open(const char* name)
{
    if (!name)
        return false;
    std::lock_guard<std::mutex> lock(g_popupMutex);
    auto it = g_popupOpen.find(name);
    return it != g_popupOpen.end() && it->second;
}

uint32_t module::core::graphics::ui::lua_get_id(const char* name)
{
    if (!name)
        return 0;
    std::lock_guard<std::mutex> lock(g_popupMutex);
    auto it = g_ids.find(name);
    return it == g_ids.end() ? 0 : it->second;
}

bool module::core::graphics::ui::lua_text_size(const char* text, float& x, float& y)
{
    x = y = 0.f;
    if (!text)
        return false;
    std::lock_guard<std::mutex> lock(g_popupMutex);
    auto it = g_textSizes.find(text);
    if (it == g_textSizes.end())
        return false;
    x = it->second.first;
    y = it->second.second;
    return true;
}

bool module::core::graphics::ui::lua_drag_source_open(const char* window)
{
    if (!window)
        return false;
    std::lock_guard<std::mutex> lock(g_popupMutex);
    auto it = g_popupOpen.find(std::string("drag:") + window);
    return it != g_popupOpen.end() && it->second;
}

bool module::core::graphics::ui::lua_drag_target_open(const char* window)
{
    if (!window)
        return false;
    std::lock_guard<std::mutex> lock(g_popupMutex);
    auto it = g_popupOpen.find(std::string("target:") + window);
    return it != g_popupOpen.end() && it->second;
}

bool module::core::graphics::ui::lua_accept_payload(const char* type, char* out, size_t outSize)
{
    if (!type || !out || outSize == 0)
        return false;
    out[0] = '\0';
    std::lock_guard<std::mutex> lock(g_popupMutex);
    auto it = g_payloads.find(type);
    if (it == g_payloads.end())
        return false;
    strncpy_s(out, outSize, it->second.c_str(), _TRUNCATE);
    return true;
}

bool module::core::graphics::ui::lua_style_color(int index, float& r, float& g, float& b, float& a)
{
    r = g = b = a = 0.f;
    if (index < 0 || index >= ImGuiCol_COUNT)
        return false;
    std::lock_guard<std::mutex> lock(g_popupMutex);
    r = g_styleColors[index][0];
    g = g_styleColors[index][1];
    b = g_styleColors[index][2];
    a = g_styleColors[index][3];
    return true;
}

bool module::core::graphics::ui::lua_key_down(int key)
{
    return key_query(g_keysDown, key);
}

bool module::core::graphics::ui::lua_key_pressed(int key)
{
    return key_query(g_keysPressed, key);
}

bool module::core::graphics::ui::lua_key_released(int key)
{
    return key_query(g_keysReleased, key);
}

bool module::core::graphics::ui::lua_key_repeated(int key)
{
    return key_query(g_keysRepeated, key);
}

bool module::core::graphics::ui::lua_mouse_state(int kind, int button)
{
    if (kind < 0 || kind > 4 || button < 0 || button > 4)
        return false;
    return g_mouseState[kind][button].load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_content_avail(float& x, float& y)
{
    x = g_availX.load(std::memory_order_relaxed);
    y = g_availY.load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_cursor_pos(float& x, float& y)
{
    x = g_cursorX.load(std::memory_order_relaxed);
    y = g_cursorY.load(std::memory_order_relaxed);
}

void module::core::graphics::ui::lua_cursor_screen_pos(float& x, float& y)
{
    x = g_cursorScreenX.load(std::memory_order_relaxed);
    y = g_cursorScreenY.load(std::memory_order_relaxed);
}

static std::unordered_map<std::string, bool> checkbox_states;
static std::unordered_map<std::string, float> slider_states;
static std::unordered_map<std::string, int> slider_int_states;
static std::unordered_map<std::string, int> combo_states;
static std::unordered_map<std::string, int> listbox_states;

std::vector<module::core::graphics::ui::editor_tab_t> module::core::graphics::ui::c_ui::editor_tabs;
int module::core::graphics::ui::c_ui::active_tab = 0;
int module::core::graphics::ui::c_ui::tab_counter = 0;
int module::core::graphics::ui::c_ui::current_script = 0;

static const char* script_labels[] = {"Infinite Yield.lua",  "UNC Check.lua", "Vuln Test.lua",   "Unnamed ESP.lua",
                                      "Myriad.lua",          "sUNC.lua",      "Cobalt.lua",      "Dex.lua",
                                      "Executor Tester.lua", "debUNC.lua",    "Thoroughtest.lua"};

static const char* script_sources[] = {
    ("loadstring(game:HttpGet(\"https://raw.githubusercontent.com/EdgeIY/infiniteyield/master/source\"))()"),
    ("loadstring(game:HttpGet(\"https://raw.githubusercontent.com/unified-naming-convention/NamingStandard/refs/heads/"
     "main/UNCCheckEnv.lua\"))()"),
    ("loadstring(game:HttpGet(\"https://raw.githubusercontent.com/zryr/Vulnerability-Check/refs/heads/main/"
     "Script\"))()"),
    ("pcall(function() "
     "loadstring(game:HttpGet('https://raw.githubusercontent.com/ic3w0lf22/Unnamed-ESP/master/UnnamedESP.lua'))() "
     "end)"),
    ("loadstring(game:HttpGetAsync(\"https://github.com/Proton-Utilities/Myriad/releases/latest/download/"
     "myriad.luau\"))()"),
    ("getgenv().sUNCDebug = {[\"printcheckpoints\"] = false, [\"delaybetweentests\"] = 0, [\"printtesttimetaken\"] = "
     "false} loadstring(game:HttpGet(\"https://script.sunc.su/\"))()"),
    ("loadstring(game:HttpGet(\"https://raw.githubusercontent.com/Wortexios/CobaltSpy/refs/heads/main/Cobalt\"))()"),
    ("loadstring(game:HttpGet(\"https://raw.githubusercontent.com/infyiff/backup/main/dex.lua\"))()"),
    ("loadstring(game:HttpGet(\"https://raw.githubusercontent.com/GmilerlolYT/ExecutorTester/refs/heads/main/"
     "Hi\"))()"),
    ("loadstring(game:HttpGet(\"https://github.com/alyssagithub/debUNC/raw/main/debUNC.luau\"))()"),
    ("loadstring(game:HttpGet(\"https://thoroughtest.lol/script\"))()")};

namespace
{
void seed_builtin_script(const std::filesystem::path& folder, const char* name, const char* source)
{
    if (!name || !name[0] || !source)
        return;
    std::error_code ec;
    const std::filesystem::path path = folder / name;
    if (std::filesystem::exists(path, ec) && !ec)
        return;
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out)
        return;
    out << source << '\n';
}
} // namespace

void module::core::graphics::ui::ensure_builtin_scripts()
{
    if (Shared::scripts_folder.empty())
        return;
    std::error_code ec;
    std::filesystem::create_directories(Shared::scripts_folder, ec);
    if (ec)
        return;
    for (int i = 0; i < IM_ARRAYSIZE(script_labels) && i < IM_ARRAYSIZE(script_sources); ++i)
        seed_builtin_script(Shared::scripts_folder, script_labels[i], script_sources[i]);
}

namespace
{
constexpr size_t kMaxQueuedCallbacks = 512;
constexpr size_t kMaxQueuedToasts = 32;

std::mutex& callback_mutex()
{
    static std::mutex mutex;
    return mutex;
}

std::deque<std::function<void(lua_State*)>>& callback_queue()
{
    static std::deque<std::function<void(lua_State*)>> queue;
    return queue;
}

struct pending_toast_t
{
    std::string title;
    std::string content;
};

std::mutex& toast_mutex()
{
    static std::mutex mutex;
    return mutex;
}

std::deque<pending_toast_t>& toast_queue()
{
    static std::deque<pending_toast_t> queue;
    return queue;
}

// Cheap cross-thread hint so the renderer can skip locking the toast queue on
// frames where no toast was queued.
std::atomic_bool g_toast_pending{false};
} // namespace

void module::core::graphics::ui::c_ui::queue_callback(std::function<void(lua_State*)> callback)
{
    if (!callback)
        return;
    std::lock_guard<std::mutex> lock(callback_mutex());
    // Drop the oldest when the game thread is not draining, so a stalled
    // scheduler cannot grow this without bound.
    if (callback_queue().size() >= kMaxQueuedCallbacks)
        callback_queue().pop_front();
    callback_queue().push_back(std::move(callback));
}

void module::core::graphics::ui::c_ui::run_pending_callbacks(lua_State* L)
{
    std::deque<std::function<void(lua_State*)>> batch;
    {
        std::lock_guard<std::mutex> lock(callback_mutex());
        batch.swap(callback_queue());
    }

    if (!L)
        return;

    for (auto& callback : batch)
        callback(L);
}

void module::core::graphics::ui::c_ui::queue_toast(const std::string& title, const std::string& content)
{
    std::lock_guard<std::mutex> lock(toast_mutex());
    if (!toast_queue().empty())
    {
        const pending_toast_t& last = toast_queue().back();
        if (last.title == title && last.content == content)
            return;
    }
    if (toast_queue().size() >= kMaxQueuedToasts)
        toast_queue().pop_front();
    toast_queue().push_back({title, content});
    g_toast_pending.store(true, std::memory_order_release);
}

void module::core::graphics::ui::c_ui::flush_toasts()
{
    if (!g_toast_pending.exchange(false, std::memory_order_acq_rel))
        return;

    std::deque<pending_toast_t> batch;
    {
        std::lock_guard<std::mutex> lock(toast_mutex());
        batch.swap(toast_queue());
    }

    for (auto& toast : batch)
    {
        bool duplicate = false;
        for (auto& active : ImGui::notifications)
        {
            if (active.get_phase() == ImGuiToastPhase_Expired)
                continue;
            const char* at = active.get_title();
            const char* ac = active.get_content();
            if (toast.title == (at ? at : "") && toast.content == (ac ? ac : ""))
            {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
            continue;
        ImGuiToast entry(ImGuiToastType_Info, 4000);
        entry.set_title("%s", toast.title.c_str());
        entry.set_content("%s", toast.content.c_str());
        ImGui::InsertNotification(entry);
    }
}

void module::core::graphics::ui::c_ui::fire_callback_void(int ref)
{
    if (ref == LUA_NOREF || ref == LUA_REFNIL)
        return;
    queue_callback(
        [ref](lua_State* L)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                return;
            }
            lua_pcall(L, 0, 0, 0);
        });
}

void module::core::graphics::ui::c_ui::fire_callback_bool(int ref, bool val)
{
    if (ref == LUA_NOREF || ref == LUA_REFNIL)
        return;
    queue_callback(
        [ref, val](lua_State* L)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                return;
            }
            lua_pushboolean(L, val);
            lua_pcall(L, 1, 0, 0);
        });
}

void module::core::graphics::ui::c_ui::fire_callback_float(int ref, float val)
{
    if (ref == LUA_NOREF || ref == LUA_REFNIL)
        return;
    queue_callback(
        [ref, val](lua_State* L)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                return;
            }
            lua_pushnumber(L, val);
            lua_pcall(L, 1, 0, 0);
        });
}

void module::core::graphics::ui::c_ui::fire_callback_str(int ref, const std::string& val)
{
    if (ref == LUA_NOREF || ref == LUA_REFNIL)
        return;
    queue_callback(
        [ref, val](lua_State* L)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                return;
            }
            lua_pushstring(L, val.c_str());
            lua_pcall(L, 1, 0, 0);
        });
}

void module::core::graphics::ui::c_ui::fire_callback_int(int ref, int val)
{
    if (ref == LUA_NOREF || ref == LUA_REFNIL)
        return;
    queue_callback(
        [ref, val](lua_State* L)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                return;
            }
            lua_pushinteger(L, val);
            lua_pcall(L, 1, 0, 0);
        });
}

void module::core::graphics::ui::c_ui::fire_callback_color(int ref, float r, float g, float b, float a)
{
    if (ref == LUA_NOREF || ref == LUA_REFNIL)
        return;
    queue_callback(
        [ref, r, g, b, a](lua_State* L)
        {
            lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                return;
            }
            lua_pushnumber(L, r);
            lua_pushnumber(L, g);
            lua_pushnumber(L, b);
            lua_pushnumber(L, a);
            lua_pcall(L, 4, 0, 0);
        });
}

namespace
{
void apply_oled_lua_palette(TextEditor& editor)
{
    editor.SetLanguageDefinition(TextEditor::Lua());
    editor.SetShowWhitespaces(false);
    editor.SetTabSize(4);

    // Syntax colors follow Roblox Studio's default dark "Luau" scheme
    // (RobloxDefault preset): pink keywords, green strings, cyan builtins,
    // yellow function names, blue properties and orange numbers/literals.
    TextEditor::Palette pal = TextEditor::GetDarkPalette();
    pal[static_cast<int>(TextEditor::PaletteIndex::Default)] = IM_COL32(204, 204, 204, 255);         // #CCCCCC
    pal[static_cast<int>(TextEditor::PaletteIndex::Keyword)] = IM_COL32(248, 109, 124, 255);         // #F86D7C
    pal[static_cast<int>(TextEditor::PaletteIndex::Number)] = IM_COL32(255, 198, 0, 255);            // #FFC600
    pal[static_cast<int>(TextEditor::PaletteIndex::String)] = IM_COL32(173, 241, 149, 255);          // #ADF195
    pal[static_cast<int>(TextEditor::PaletteIndex::CharLiteral)] = IM_COL32(173, 241, 149, 255);     // #ADF195
    pal[static_cast<int>(TextEditor::PaletteIndex::Punctuation)] = IM_COL32(204, 204, 204, 255);     // #CCCCCC
    pal[static_cast<int>(TextEditor::PaletteIndex::Preprocessor)] = IM_COL32(204, 204, 204, 255);    // #CCCCCC
    pal[static_cast<int>(TextEditor::PaletteIndex::Identifier)] = IM_COL32(204, 204, 204, 255);      // #CCCCCC
    pal[static_cast<int>(TextEditor::PaletteIndex::KnownIdentifier)] = IM_COL32(132, 214, 247, 255); // #84D6F7
    pal[static_cast<int>(TextEditor::PaletteIndex::PreprocIdentifier)] = IM_COL32(204, 204, 204, 255);
    pal[static_cast<int>(TextEditor::PaletteIndex::Comment)] = IM_COL32(102, 102, 102, 255);          // #666666
    pal[static_cast<int>(TextEditor::PaletteIndex::MultiLineComment)] = IM_COL32(102, 102, 102, 255); // #666666
    pal[static_cast<int>(TextEditor::PaletteIndex::FunctionName)] = IM_COL32(253, 251, 172, 255);     // #FDFBAC
    pal[static_cast<int>(TextEditor::PaletteIndex::Builtin)] = IM_COL32(132, 214, 247, 255);          // #84D6F7
    pal[static_cast<int>(TextEditor::PaletteIndex::Property)] = IM_COL32(97, 161, 241, 255);          // #61A1F1
    pal[static_cast<int>(TextEditor::PaletteIndex::Literal)] = IM_COL32(255, 198, 0, 255);            // #FFC600
    pal[static_cast<int>(TextEditor::PaletteIndex::Background)] = IM_COL32(9, 9, 10, 255);
    pal[static_cast<int>(TextEditor::PaletteIndex::Cursor)] = IM_COL32(255, 255, 255, 255);
    pal[static_cast<int>(TextEditor::PaletteIndex::Selection)] = IM_COL32(255, 255, 255, 46);
    pal[static_cast<int>(TextEditor::PaletteIndex::ErrorMarker)] = IM_COL32(255, 0, 0, 180);
    pal[static_cast<int>(TextEditor::PaletteIndex::Breakpoint)] = IM_COL32(255, 68, 68, 128);
    pal[static_cast<int>(TextEditor::PaletteIndex::LineNumber)] = IM_COL32(102, 102, 102, 255); // #666666
    pal[static_cast<int>(TextEditor::PaletteIndex::CurrentLineFill)] = IM_COL32(18, 18, 21, 255);
    pal[static_cast<int>(TextEditor::PaletteIndex::CurrentLineFillInactive)] = IM_COL32(9, 9, 10, 255);
    pal[static_cast<int>(TextEditor::PaletteIndex::CurrentLineEdge)] = IM_COL32(33, 33, 37, 255);
    editor.SetPalette(pal);
}
} // namespace

namespace
{
// Preserve the existing execution target selection (all instances by default).
Instances::DispatchMode g_execute_mode = Instances::DispatchMode::All;
std::unordered_set<std::string> g_selected_instance_ids;
bool g_tabs_dirty = false;
std::chrono::steady_clock::time_point g_tabs_dirty_since{};

std::filesystem::path get_tabs_state_path()
{
    if (!Shared::workspace_folder.empty())
        return Shared::workspace_folder.parent_path() / "tabs.json";
    return {};
}

static std::atomic<bool> g_tabs_save_in_flight{false};

void save_editor_tabs_async()
{
    bool expected = false;
    if (!g_tabs_save_in_flight.compare_exchange_strong(expected, true))
        return;

    const auto path = get_tabs_state_path();
    if (path.empty())
    {
        g_tabs_save_in_flight.store(false);
        return;
    }

    struct TabSnapshot
    {
        std::string name;
        std::string content;
    };
    std::vector<TabSnapshot> snapshot;
    snapshot.reserve(module::core::graphics::ui::c_ui::editor_tabs.size());
    for (const auto& tab : module::core::graphics::ui::c_ui::editor_tabs)
        snapshot.push_back({tab.name, tab.editor.GetText()});
    const int active = module::core::graphics::ui::c_ui::active_tab;
    g_tabs_dirty = false;

    std::thread(
        [path, active, snap = std::move(snapshot)]()
        {
            try
            {
                nlohmann::json root;
                root["active_tab"] = active;
                nlohmann::json arr = nlohmann::json::array();
                for (const auto& tab : snap)
                {
                    nlohmann::json item;
                    item["name"] = tab.name;
                    item["content"] = tab.content;
                    arr.push_back(std::move(item));
                }
                root["tabs"] = std::move(arr);

                std::error_code ec;
                std::filesystem::create_directories(path.parent_path(), ec);
                std::ofstream out(path, std::ios::binary | std::ios::trunc);
                if (out)
                {
                    const std::string dumped = root.dump();
                    out.write(dumped.data(), static_cast<std::streamsize>(dumped.size()));
                }
            }
            catch (...)
            {
            }
            g_tabs_save_in_flight.store(false);
        })
        .detach();
}

void save_editor_tabs_now()
{
    const auto path = get_tabs_state_path();
    if (path.empty())
        return;
    try
    {
        nlohmann::json root;
        root["active_tab"] = module::core::graphics::ui::c_ui::active_tab;
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& tab : module::core::graphics::ui::c_ui::editor_tabs)
        {
            nlohmann::json item;
            item["name"] = tab.name;
            item["content"] = tab.editor.GetText();
            arr.push_back(std::move(item));
        }
        root["tabs"] = std::move(arr);

        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (out)
        {
            const std::string dumped = root.dump();
            out.write(dumped.data(), static_cast<std::streamsize>(dumped.size()));
        }
    }
    catch (...)
    {
    }
    g_tabs_dirty = false;
}

void mark_tabs_dirty()
{
    g_tabs_dirty = true;
    g_tabs_dirty_since = std::chrono::steady_clock::now();
}

void maybe_autosave_editor_tabs()
{
    if (!g_tabs_dirty)
        return;
    if (std::chrono::steady_clock::now() - g_tabs_dirty_since >= std::chrono::milliseconds(1500))
        save_editor_tabs_async();
}

bool load_editor_tabs_from_disk()
{
    const auto path = get_tabs_state_path();
    if (path.empty())
        return false;
    try
    {
        std::ifstream in(path, std::ios::binary);
        if (!in)
            return false;
        std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (raw.empty())
            return false;
        const auto root = nlohmann::json::parse(raw);
        if (!root.is_object() || !root.contains("tabs") || !root["tabs"].is_array() || root["tabs"].empty())
            return false;

        module::core::graphics::ui::c_ui::editor_tabs.clear();
        for (const auto& item : root["tabs"])
        {
            if (!item.is_object())
                continue;
            const std::string name = item.value("name", std::string("Untitled"));
            const std::string content = item.value("content", std::string{});
            module::core::graphics::ui::c_ui::editor_tabs.emplace_back(name);
            apply_oled_lua_palette(module::core::graphics::ui::c_ui::editor_tabs.back().editor);
            if (!content.empty())
                module::core::graphics::ui::c_ui::editor_tabs.back().editor.SetText(content);
            ++module::core::graphics::ui::c_ui::tab_counter;
        }
        if (module::core::graphics::ui::c_ui::editor_tabs.empty())
            return false;
        int saved_active = root.value("active_tab", 0);
        if (saved_active < 0 || saved_active >= static_cast<int>(module::core::graphics::ui::c_ui::editor_tabs.size()))
            saved_active = 0;
        module::core::graphics::ui::c_ui::active_tab = saved_active;
        return true;
    }
    catch (...)
    {
        return false;
    }
}

const char* dispatch_mode_label(Instances::DispatchMode mode)
{
    switch (mode)
    {
    case Instances::DispatchMode::All:
        return "Execute All";
    case Instances::DispatchMode::Selected:
        return "Execute Selected";
    case Instances::DispatchMode::Current:
    default:
        return "Execute Current";
    }
}
} // namespace

void module::core::graphics::ui::c_ui::add_tab(const std::string& name, const std::string& content)
{
    tab_counter++;
    std::string tab_name = name.empty() ? ("Untitled " + std::to_string(tab_counter)) : name;
    editor_tabs.emplace_back(tab_name);
    apply_oled_lua_palette(editor_tabs.back().editor);
    if (!content.empty())
        editor_tabs.back().editor.SetText(content);
    active_tab = static_cast<int>(editor_tabs.size()) - 1;
    save_editor_tabs_now();
}

void module::core::graphics::ui::c_ui::close_tab(int index)
{
    if (index < 0 || index >= (int)editor_tabs.size())
        return;
    if (editor_tabs.size() <= 1)
        return;
    editor_tabs.erase(editor_tabs.begin() + index);
    if (index < active_tab)
        --active_tab;
    if (active_tab >= (int)editor_tabs.size())
        active_tab = (int)editor_tabs.size() - 1;
    if (active_tab < 0)
        active_tab = 0;
    save_editor_tabs_now();
}

// ── LocalPlayer profile (real DisplayName/@username + Roblox API avatar) ──
std::mutex g_localplayer_mutex;
std::string g_localplayer_name = "Player";
std::string g_localplayer_display = "Player";
uint64_t g_localplayer_userid = 0;
std::atomic<bool> g_localplayer_fetch_busy{false};
std::atomic<uint64_t> g_localplayer_avatar_userid{0};
std::atomic<bool> g_avatar_fetch_busy{false};
std::atomic<uint64_t> g_avatar_next_try_tick{0};
std::atomic<uint32_t> g_avatar_fail_count{0};
std::atomic<uint64_t> g_avatar_fail_uid{0};
std::mutex g_avatar_pending_mutex;
std::string g_avatar_pending_bytes;
uint64_t g_avatar_pending_uid = 0;

bool winhttp_get_bytes(const std::string& url, std::string& out, size_t max_bytes = 4 * 1024 * 1024)
{
    out.clear();
    const size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos)
        return false;
    const bool https = url.compare(0, scheme_end, "https") == 0;
    const size_t host_start = scheme_end + 3;
    const size_t path_start = url.find('/', host_start);
    const std::string host =
        url.substr(host_start, path_start == std::string::npos ? std::string::npos : path_start - host_start);
    const std::string path = path_start == std::string::npos ? "/" : url.substr(path_start);
    const std::wstring whost(host.begin(), host.end());
    const std::wstring wpath(path.begin(), path.end());
    HINTERNET session = WinHttpOpen(L"OreoExecutor/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session)
        return false;
    WinHttpSetTimeouts(session, 5000, 5000, 8000, 8000);
    HINTERNET connect =
        WinHttpConnect(session, whost.c_str(), https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT, 0);
    bool ok = false;
    if (connect)
    {
        HINTERNET request = WinHttpOpenRequest(connect, L"GET", wpath.c_str(), nullptr, WINHTTP_NO_REFERER,
                                               WINHTTP_DEFAULT_ACCEPT_TYPES, https ? WINHTTP_FLAG_SECURE : 0);
        if (request)
        {
            if (WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(request, nullptr))
            {
                DWORD status = 0;
                DWORD status_size = sizeof(status);
                WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size, WINHTTP_NO_HEADER_INDEX);
                if (status >= 200 && status < 300)
                {
                    ok = true;
                    DWORD available = 0;
                    while (WinHttpQueryDataAvailable(request, &available) && available > 0)
                    {
                        std::string chunk(available, '\0');
                        DWORD read = 0;
                        if (!WinHttpReadData(request, chunk.data(), available, &read) || read == 0)
                        {
                            ok = false;
                            break;
                        }
                        chunk.resize(read);
                        if (out.size() + read > max_bytes)
                        {
                            ok = false;
                            break;
                        }
                        out += chunk;
                    }
                }
            }
            WinHttpCloseHandle(request);
        }
        WinHttpCloseHandle(connect);
    }
    WinHttpCloseHandle(session);
    return ok;
}

// The in-game LocalPlayer is only reachable while a Roblox session exists, so the last seen profile
// (UserId, @username, display name) and avatar are cached next to the data folders and shown on the home menu.
std::filesystem::path profile_cache_root()
{
    if (Shared::scripts_folder.empty())
        return {};
    return Shared::scripts_folder.parent_path();
}

void save_profile_cache(uint64_t uid, const std::string& name, const std::string& display)
{
    const auto root = profile_cache_root();
    if (root.empty() || uid == 0)
        return;
    std::ofstream f(root / "profile.cache", std::ios::binary | std::ios::trunc);
    if (f)
        f << uid << '\n' << name << '\n' << display << '\n';
}

void save_avatar_cache(uint64_t uid, const std::string& bytes)
{
    const auto root = profile_cache_root();
    if (root.empty() || uid == 0 || bytes.size() < 16)
        return;
    std::ofstream f(root / "avatar.cache", std::ios::binary | std::ios::trunc);
    if (f)
    {
        f << uid << '\n';
        f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
}

void discover_profile_from_logs();

void load_profile_cache_once()
{
    static bool loaded = false;
    if (loaded)
        return;
    const auto root = profile_cache_root();
    if (root.empty())
        return; // data folders not initialised yet; try again next frame
    loaded = true;
    uint64_t uid = 0;
    {
        std::ifstream f(root / "profile.cache", std::ios::binary);
        std::string uid_line, name, display;
        if (f && std::getline(f, uid_line) && std::getline(f, name) && std::getline(f, display))
        {
            uid = std::strtoull(uid_line.c_str(), nullptr, 10);
            std::lock_guard<std::mutex> lock(g_localplayer_mutex);
            if (uid != 0 && g_localplayer_userid == 0)
            {
                g_localplayer_userid = uid;
                if (!name.empty())
                    g_localplayer_name = name;
                if (!display.empty())
                    g_localplayer_display = display;
            }
            else
                uid = 0;
        }
    }
    if (uid == 0)
    {
        discover_profile_from_logs();
        return;
    }
    std::ifstream a(root / "avatar.cache", std::ios::binary);
    std::string uid_line;
    if (a && std::getline(a, uid_line) && std::strtoull(uid_line.c_str(), nullptr, 10) == uid)
    {
        std::string bytes((std::istreambuf_iterator<char>(a)), std::istreambuf_iterator<char>());
        if (bytes.size() >= 16 && bytes.size() <= 4 * 1024 * 1024)
        {
            std::lock_guard<std::mutex> lock(g_avatar_pending_mutex);
            if (g_avatar_pending_bytes.empty())
            {
                g_avatar_pending_bytes = std::move(bytes);
                g_avatar_pending_uid = uid;
            }
        }
    }
}

// Returns true when image bytes were queued for the render thread. The thumbnail API answers
// "Pending" for avatars it has not rendered yet and rate-limits bursts, so callers retry with backoff.
bool fetch_localplayer_avatar(uint64_t userid)
{
    if (userid == 0)
        return false;
    std::string bytes;
    std::string json;
    const std::string api = "https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=" + std::to_string(userid) +
                            "&size=150x150&format=Png&isCircular=false";
    if (winhttp_get_bytes(api, json, 256 * 1024) && json.find("Completed") != std::string::npos)
    {
        const size_t pos = json.find("\"imageUrl\"");
        size_t url_start = std::string::npos;
        if (pos != std::string::npos)
        {
            const size_t colon = json.find(':', pos);
            const size_t quote = colon == std::string::npos ? colon : json.find('"', colon);
            if (quote != std::string::npos)
                url_start = quote + 1;
        }
        if (url_start != std::string::npos)
        {
            const size_t url_end = json.find('"', url_start);
            if (url_end != std::string::npos && url_end > url_start)
            {
                std::string clean;
                for (size_t i = url_start; i < url_end; ++i)
                {
                    if (json[i] == '\\' && i + 1 < url_end && json[i + 1] == '/')
                    {
                        clean.push_back('/');
                        ++i;
                    }
                    else
                        clean.push_back(json[i]);
                }
                if (clean.rfind("https://", 0) != 0 || !winhttp_get_bytes(clean, bytes, 4 * 1024 * 1024))
                    bytes.clear();
            }
        }
    }
    if (bytes.empty())
    {
        // Redirecting endpoint that serves the same headshot; WinHTTP follows the redirect itself.
        const std::string legacy = "https://www.roblox.com/headshot-thumbnail/image?userId=" + std::to_string(userid) +
                                   "&width=150&height=150&format=png";
        if (!winhttp_get_bytes(legacy, bytes, 4 * 1024 * 1024))
            bytes.clear();
    }
    if (bytes.size() < 16)
    {
        LOGF("Profile", "avatar fetch failed for user %llu (api reply: %.120s)",
             static_cast<unsigned long long>(userid), json.c_str());
        return false;
    }
    LOGF("Profile", "avatar downloaded for user %llu (%zu bytes)", static_cast<unsigned long long>(userid),
         bytes.size());
    save_avatar_cache(userid, bytes);
    // Never touch the D3D11 device from this worker thread. The render thread
    // uploads the pending bytes on its next frame.
    std::lock_guard<std::mutex> lock(g_avatar_pending_mutex);
    g_avatar_pending_bytes = std::move(bytes);
    g_avatar_pending_uid = userid;
    return true;
}

// Starts (at most one) background avatar download for the given UserId, with backoff after failures.
void maybe_fetch_avatar(uint64_t uid)
{
    if (uid == 0 || g_localplayer_avatar_userid.load(std::memory_order_acquire) == uid)
        return;
    if (g_avatar_fail_uid.exchange(uid, std::memory_order_acq_rel) != uid)
    {
        g_avatar_fail_count.store(0, std::memory_order_release);
        g_avatar_next_try_tick.store(0, std::memory_order_release);
    }
    if (GetTickCount64() < g_avatar_next_try_tick.load(std::memory_order_acquire) ||
        g_avatar_fetch_busy.exchange(true, std::memory_order_acq_rel))
        return;
    std::thread(
        [uid]()
        {
            const bool ok = fetch_localplayer_avatar(uid);
            const uint32_t fails = ok ? 0 : g_avatar_fail_count.fetch_add(1, std::memory_order_acq_rel) + 1;
            g_avatar_fail_count.store(fails, std::memory_order_release);
            // Success: leave time for the render thread to upload before any re-fetch.
            const uint64_t wait_ms = ok ? 15000ull : ((std::min<uint64_t>)(60000ull, 2000ull << (std::min)(fails, 5u)));
            g_avatar_next_try_tick.store(GetTickCount64() + wait_ms, std::memory_order_release);
            g_avatar_fetch_busy.store(false, std::memory_order_release);
        })
        .detach();
}

// First launch with no cache: the Roblox client writes the signed-in account into its own logs
// (%LOCALAPPDATA%\Roblox\logs). Heuristic, verified only against the formats listed in
// scan_text_for_user_ids; the public users API then supplies the name and display name.
struct LogUserIds
{
    uint64_t join_id = 0;                        // last "UserId":N next to "UserName": (join ticket JSON)
    std::unordered_map<uint64_t, int> id_counts; // "userid: N" occurrences
};

void scan_text_for_user_ids(const std::string& raw, LogUserIds& out)
{
    std::string t(raw);
    for (char& c : t)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    auto parse_digits = [&](size_t pos, uint64_t& value) -> bool
    {
        while (pos < t.size() && (t[pos] == ' ' || t[pos] == '"'))
            ++pos;
        uint64_t v = 0;
        size_t n = 0;
        while (pos < t.size() && t[pos] >= '0' && t[pos] <= '9' && n < 16)
        {
            v = v * 10 + static_cast<uint64_t>(t[pos] - '0');
            ++pos;
            ++n;
        }
        if (n == 0 || v == 0 || v > (1ull << 53))
            return false;
        value = v;
        return true;
    };
    // Join ticket JSON: "UserId":123,"UserName":"..." (also URL-encoded as %22UserId%22%3a123).
    for (const char* needle : {"\"userid\":", "%22userid%22%3a"})
    {
        const size_t len = std::strlen(needle);
        for (size_t pos = t.find(needle); pos != std::string::npos; pos = t.find(needle, pos + len))
        {
            uint64_t v = 0;
            const std::string window = t.substr(pos, 160);
            if (parse_digits(pos + len, v) && (window.find("\"username\"") != std::string::npos ||
                                               window.find("%22username%22") != std::string::npos))
                out.join_id = v;
        }
    }
    for (size_t pos = t.find("userid:"); pos != std::string::npos; pos = t.find("userid:", pos + 7))
    {
        uint64_t v = 0;
        if (parse_digits(pos + 7, v))
            ++out.id_counts[v];
    }
}

void discover_profile_from_logs()
{
    std::thread(
        []()
        {
            char local[MAX_PATH]{};
            if (!GetEnvironmentVariableA("LOCALAPPDATA", local, MAX_PATH))
                return;
            const std::filesystem::path dir = std::filesystem::path(local) / "Roblox" / "logs";
            std::error_code ec;
            std::vector<std::pair<std::filesystem::file_time_type, std::filesystem::path>> files;
            for (const auto& e : std::filesystem::directory_iterator(dir, ec))
            {
                std::error_code fe;
                if (!e.is_regular_file(fe))
                    continue;
                const auto ext = e.path().extension().string();
                if (ext == ".log" || ext == ".txt")
                    files.emplace_back(e.last_write_time(fe), e.path());
            }
            std::sort(files.begin(), files.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
            if (files.size() > 4)
                files.resize(4);
            LogUserIds ids;
            for (const auto& f : files)
            {
                std::ifstream in(f.second, std::ios::binary);
                if (!in)
                    continue;
                constexpr std::streamoff kChunk = 1024 * 1024;
                in.seekg(0, std::ios::end);
                const std::streamoff size = in.tellg();
                std::string head(static_cast<size_t>((std::min)(size, kChunk)), '\0');
                in.seekg(0);
                in.read(head.data(), static_cast<std::streamsize>(head.size()));
                head.resize(static_cast<size_t>(in.gcount()));
                scan_text_for_user_ids(head, ids);
                if (size > kChunk)
                {
                    std::string tail(static_cast<size_t>((std::min)(size - kChunk, kChunk)), '\0');
                    in.clear();
                    in.seekg(size - static_cast<std::streamoff>(tail.size()));
                    in.read(tail.data(), static_cast<std::streamsize>(tail.size()));
                    tail.resize(static_cast<size_t>(in.gcount()));
                    scan_text_for_user_ids(tail, ids);
                }
                if (ids.join_id != 0)
                    break; // newest file with a join ticket wins
            }
            uint64_t uid = ids.join_id;
            if (uid == 0)
            {
                int best = 0;
                for (const auto& [id, count] : ids.id_counts)
                    if (count > best)
                    {
                        best = count;
                        uid = id;
                    }
            }
            if (uid == 0)
            {
                LOGF("Profile", "no signed-in UserId found in %zu Roblox log file(s)", files.size());
                return;
            }
            LOGF("Profile", "UserId %llu taken from the Roblox logs (%s)", static_cast<unsigned long long>(uid),
                 ids.join_id ? "join ticket" : "most frequent userid");
            std::string body;
            std::string name, display;
            if (winhttp_get_bytes("https://users.roblox.com/v1/users/" + std::to_string(uid), body, 64 * 1024))
            {
                const auto j = nlohmann::json::parse(body, nullptr, false);
                if (j.is_object())
                {
                    name = j.value("name", "");
                    display = j.value("displayName", "");
                }
            }
            if (name.empty())
            {
                LOGF("Profile", "users API gave no name for %llu", static_cast<unsigned long long>(uid));
                return;
            }
            {
                std::lock_guard<std::mutex> lock(g_localplayer_mutex);
                if (g_localplayer_userid != 0)
                    return; // a live session already supplied the profile
                g_localplayer_userid = uid;
                g_localplayer_name = name;
                g_localplayer_display = display.empty() ? name : display;
            }
            save_profile_cache(uid, name, display.empty() ? name : display);
            maybe_fetch_avatar(uid);
        })
        .detach();
}

void request_localplayer_profile()
{
    if (g_localplayer_fetch_busy.exchange(true, std::memory_order_acq_rel))
        return;
    module::core::graphics::ui::c_ui::queue_callback(
        [](lua_State* L)
        {
            g_localplayer_fetch_busy.store(false, std::memory_order_release);
            if (!L)
                return;
            const int top = lua_gettop(L);
            lua_getglobal(L, "loadstring");
            if (lua_isfunction(L, -1))
            {
                static const char* kSrc =
                    "local ok, plr = pcall(function() return game:GetService('Players').LocalPlayer end)\n"
                    "if not ok or not plr then return nil end\n"
                    "return plr.UserId, plr.Name, plr.DisplayName\n";
                lua_pushstring(L, kSrc);
                lua_pushstring(L, "oreo_localplayer_profile");
                if (lua_pcall(L, 2, 1, 0) == LUA_OK && lua_isfunction(L, -1))
                {
                    if (lua_pcall(L, 0, 3, 0) == LUA_OK && lua_isnumber(L, -3))
                    {
                        // lua_tointeger is 32-bit in Luau; UserIds above 2^31 must go through the double.
                        const double uid_num = lua_tonumber(L, -3);
                        const uint64_t uid = uid_num > 0 ? static_cast<uint64_t>(uid_num) : 0;
                        const char* name = lua_isstring(L, -2) ? lua_tostring(L, -2) : nullptr;
                        const char* disp = lua_isstring(L, -1) ? lua_tostring(L, -1) : nullptr;
                        uint64_t previous = 0;
                        bool changed = false;
                        {
                            std::lock_guard<std::mutex> lock(g_localplayer_mutex);
                            previous = g_localplayer_userid;
                            g_localplayer_userid = uid;
                            if (name && name[0] && g_localplayer_name != name)
                            {
                                g_localplayer_name = name;
                                changed = true;
                            }
                            if (disp && disp[0] && g_localplayer_display != disp)
                            {
                                g_localplayer_display = disp;
                                changed = true;
                            }
                            changed = changed || uid != previous;
                        }
                        if (changed)
                            save_profile_cache(uid, name ? name : "", disp ? disp : "");
                        maybe_fetch_avatar(uid);
                    }
                }
            }
            lua_settop(L, top);
        });
}

namespace
{
void apply_theme_palette();
}

void module::core::graphics::ui::c_ui::apply_blaze_style()
{
    apply_theme_palette();
    ImGuiStyle& style = ImGui::GetStyle();
    const auto& d = blaze::g;
    style.WindowRounding = 14.0f;
    style.ChildRounding = 12.0f;
    style.FrameRounding = 7.0f;
    style.PopupRounding = 12.0f;
    style.GrabRounding = 7.0f;
    style.ScrollbarRounding = 6.0f;
    style.TabRounding = 8.0f;
    style.FramePadding = ImVec2(10.0f, 5.0f);
    style.ItemSpacing = ImVec2(10.0f, 8.0f);
    style.WindowPadding = ImVec2(12.0f, 10.0f);
    ImVec4* c = style.Colors;
    auto col = [](ImU32 v) { return ImVec4(ImGui::ColorConvertU32ToFloat4(v)); };
    c[ImGuiCol_Text] = col(d.text);
    c[ImGuiCol_TextDisabled] = col(d.muted);
    c[ImGuiCol_WindowBg] = col(d.side);
    c[ImGuiCol_ChildBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_PopupBg] = col(d.popup);
    c[ImGuiCol_Border] = col(d.border_popup);
    c[ImGuiCol_BorderShadow] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg] = col(d.bg_control);
    c[ImGuiCol_FrameBgHovered] = col(d.bg_control_hover);
    c[ImGuiCol_FrameBgActive] = col(d.bg_row_active);
    c[ImGuiCol_TitleBg] = col(d.main);
    c[ImGuiCol_TitleBgActive] = col(d.main);
    c[ImGuiCol_TitleBgCollapsed] = col(d.main);
    c[ImGuiCol_MenuBarBg] = col(d.side);
    c[ImGuiCol_ScrollbarBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ScrollbarGrab] = col(d.bg_control_hover);
    c[ImGuiCol_ScrollbarGrabHovered] = col(d.border_control);
    c[ImGuiCol_ScrollbarGrabActive] = col(d.accent);
    c[ImGuiCol_CheckMark] = col(d.accent);
    c[ImGuiCol_SliderGrab] = col(d.accent);
    c[ImGuiCol_SliderGrabActive] = col(d.accent_hover);
    c[ImGuiCol_Button] = col(d.bg_control);
    c[ImGuiCol_ButtonHovered] = col(d.bg_control_hover);
    c[ImGuiCol_ButtonActive] = col(d.bg_row_active);
    c[ImGuiCol_Header] = col(d.bg_control);
    c[ImGuiCol_HeaderHovered] = col(d.bg_row_hover);
    c[ImGuiCol_HeaderActive] = col(d.bg_row_active);
    c[ImGuiCol_Separator] = col(d.border_subtle);
    c[ImGuiCol_SeparatorHovered] = col(d.border_control);
    c[ImGuiCol_SeparatorActive] = col(d.accent);
    c[ImGuiCol_ResizeGrip] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_Tab] = col(d.bg_control);
    c[ImGuiCol_TabHovered] = col(d.bg_control_hover);
    c[ImGuiCol_TabActive] = col(d.bg_row_active);
    c[ImGuiCol_TableHeaderBg] = col(d.bg_control);
    c[ImGuiCol_TableBorderStrong] = col(d.border_control);
    c[ImGuiCol_TableBorderLight] = col(d.border_subtle);
    c[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt] = ImVec4(1, 1, 1, 0.025f);
    c[ImGuiCol_TextSelectedBg] = col(d.accent_soft);
    c[ImGuiCol_DragDropTarget] = col(d.accent);
    c[ImGuiCol_DockingPreview] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_DockingEmptyBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_NavHighlight] = col(d.accent);
    c[ImGuiCol_ModalWindowDimBg] = ImVec4(8.0f / 255.0f, 8.0f / 255.0f, 12.0f / 255.0f, 0.52f);
}

void module::core::graphics::ui::c_ui::initialize()
{
    blaze::load();
    apply_blaze_style();
}

// Game console (LogService output shown under the editor)
struct game_console_entry_t
{
    std::string kind; // print, warn, error, info, attach, exec, system
    std::string text;
    std::string time;
};

std::mutex g_game_console_mutex;
std::vector<game_console_entry_t> g_game_console_entries;
uint64_t g_game_console_since = 0;
std::atomic_bool g_game_console_fetching{false};
std::atomic_bool g_game_console_clearing{false};
std::atomic<uint64_t> g_game_console_epoch{0};
uint64_t g_game_console_last_poll = 0;
bool g_game_console_collapsed = false;

std::string game_console_clock()
{
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string game_console_lower(std::string value)
{
    for (char& c : value)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}

std::string game_console_kind(const std::string& type)
{
    const std::string lower = game_console_lower(type);
    if (lower.find("error") != std::string::npos)
        return "error";
    if (lower.find("warn") != std::string::npos)
        return "warn";
    if (lower.find("info") != std::string::npos || lower.find("hint") != std::string::npos)
        return "info";
    return "print";
}

void game_console_trim_locked()
{
    constexpr size_t kMaxEntries = 800;
    if (g_game_console_entries.size() > kMaxEntries)
        g_game_console_entries.erase(g_game_console_entries.begin(),
                                     g_game_console_entries.end() - static_cast<std::ptrdiff_t>(kMaxEntries));
}

void add_game_console_notice(const std::string& kind, const std::string& text)
{
    std::lock_guard<std::mutex> lock(g_game_console_mutex);
    g_game_console_entries.push_back({kind, text, game_console_clock()});
    game_console_trim_locked();
}

bool parse_game_console_response(const std::string& text, uint64_t request_since, uint64_t epoch)
{
    const nlohmann::json parsed = nlohmann::json::parse(text, nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object())
        return false;
    const uint64_t latest_seq = parsed.value("latest_seq", static_cast<uint64_t>(0));
    std::vector<game_console_entry_t> added;
    if (parsed.contains("entries") && parsed["entries"].is_array())
    {
        for (const auto& item : parsed["entries"])
        {
            if (!item.is_object())
                continue;
            const uint64_t seq = item.value("seq", static_cast<uint64_t>(0));
            if (seq == 0 || seq <= request_since)
                continue;
            const std::string type = item.value("type", std::string("Output"));
            std::string body = item.value("text", std::string());
            const std::string kind = game_console_kind(type);
            added.push_back({kind, std::move(body), game_console_clock()});
            if (added.size() >= 500)
                break;
        }
    }
    std::lock_guard<std::mutex> lock(g_game_console_mutex);
    if (g_game_console_epoch.load(std::memory_order_acquire) != epoch)
        return false;
    if (latest_seq < g_game_console_since)
        g_game_console_since = 0;
    for (auto& entry : added)
        g_game_console_entries.push_back(std::move(entry));
    if (latest_seq > g_game_console_since)
        g_game_console_since = latest_seq;
    game_console_trim_locked();
    return true;
}

void game_console_poll_async()
{
    if (!ui_panel_shown())
        return;
    if (g_game_console_clearing.load(std::memory_order_acquire))
        return;
    const uint64_t now = GetTickCount64();
    if (now - g_game_console_last_poll < 1000)
        return;
    bool expected = false;
    if (!g_game_console_fetching.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return;
    g_game_console_last_poll = now;
    if (!Shared::IsInitializedOnGame.load(std::memory_order_acquire))
    {
        g_game_console_fetching.store(false, std::memory_order_release);
        return;
    }
    uint64_t since = 0;
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(g_game_console_mutex);
        since = g_game_console_since;
        epoch = g_game_console_epoch.load(std::memory_order_acquire);
    }
    std::thread(
        [since, epoch]()
        {
            const std::string args = nlohmann::json{{"since", since}, {"limit", 200}}.dump();
            std::string text;
            if (Mcp::RunToolDirect("get_console", args, text))
                parse_game_console_response(text, since, epoch);
            g_game_console_fetching.store(false, std::memory_order_release);
        })
        .detach();
}

void game_console_clear_async()
{
    const uint64_t epoch = g_game_console_epoch.fetch_add(1, std::memory_order_acq_rel) + 1;
    {
        std::lock_guard<std::mutex> lock(g_game_console_mutex);
        g_game_console_entries.clear();
    }
    g_game_console_clearing.store(true, std::memory_order_release);
    if (!Shared::IsInitializedOnGame.load(std::memory_order_acquire))
    {
        g_game_console_clearing.store(false, std::memory_order_release);
        return;
    }
    std::thread(
        [epoch]()
        {
            std::string text;
            if (!Mcp::RunToolDirect("get_console", "{\"since\":0,\"limit\":1}", text))
            {
                g_game_console_clearing.store(false, std::memory_order_release);
                return;
            }
            const nlohmann::json parsed = nlohmann::json::parse(text, nullptr, false);
            if (parsed.is_discarded() || !parsed.is_object())
            {
                g_game_console_clearing.store(false, std::memory_order_release);
                return;
            }
            const uint64_t latest = parsed.value("latest_seq", static_cast<uint64_t>(0));
            {
                std::lock_guard<std::mutex> lock(g_game_console_mutex);
                if (g_game_console_epoch.load(std::memory_order_acquire) == epoch)
                {
                    g_game_console_since = latest;
                    g_game_console_entries.clear();
                }
            }
            g_game_console_clearing.store(false, std::memory_order_release);
        })
        .detach();
}

static void execute_script(const std::string& src)
{
    if (src.empty())
    {
        module::core::graphics::ui::c_ui::queue_toast("Editor", "Nothing to execute");
        return;
    }
    if (g_execute_mode == Instances::DispatchMode::Selected)
    {
        std::vector<std::string> ids(g_selected_instance_ids.begin(), g_selected_instance_ids.end());
        if (ids.empty())
        {
            module::core::graphics::ui::c_ui::queue_toast("Instances",
                                                          "No instances selected - select targets in Instances tab");
            add_game_console_notice("error", "Execution failed - no instances selected");
            return;
        }
        if (Instances::DispatchScriptToTargets(src, ids) != 0)
        {
            module::core::graphics::ui::c_ui::queue_toast("Editor", "Script dispatched");
            add_game_console_notice("exec", std::string("Script executed - ") + std::to_string(ids.size()) +
                                                " selected target(s) - " + std::to_string(src.size()) + " bytes");
        }
        else
        {
            module::core::graphics::ui::c_ui::queue_toast("Editor", "No execution target available");
            add_game_console_notice("error", "Execution failed - no execution target");
        }
        return;
    }
    if (Instances::DispatchScript(src, g_execute_mode) != 0)
    {
        module::core::graphics::ui::c_ui::queue_toast("Editor", "Script dispatched");
        const char* target_label = g_execute_mode == Instances::DispatchMode::All ? "all targets" : "current instance";
        add_game_console_notice("exec", std::string("Script executed - ") + target_label + " - " +
                                            std::to_string(src.size()) + " bytes");
    }
    else
    {
        module::core::graphics::ui::c_ui::queue_toast("Editor", "No execution target available");
        add_game_console_notice("error", "Execution failed - no execution target");
    }
}

// Begin* pairs return whether their End* may run; calling End* anyway
// corrupts the ImGui window stack. One replay of a window's instruction list
// runs per frame, so the stacks are reset in draw_lua_ui before each window.
namespace
{
std::vector<bool> g_menuOpen;
std::vector<bool> g_tableOpen;
std::vector<bool> g_popupOpenStack;
std::vector<bool> g_listBoxOpenStack;
std::vector<bool> g_comboOpenStack;
std::vector<bool> g_dragSourceStack;
std::vector<bool> g_dragTargetStack;
bool g_menuBarOpen = false;
bool g_mainMenuBarOpen = false;
} // namespace

static void render_instruction(module::core::graphics::ui::ui_instruction_t* inst, const std::string& window_name)
{
    using namespace ImGui;
    switch (inst->type)
    {
    case module::core::graphics::ui::ui_instruction_t::TEXT_COLORED:
    {
        TextColored(ImVec4(inst->color[0], inst->color[1], inst->color[2], inst->color[3]), ("%s"),
                    inst->text_content.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TEXT_WRAPPED:
    {
        TextWrapped(("%s"), inst->text_content.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TEXT_DISABLED:
    {
        TextDisabled(("%s"), inst->text_content.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BULLET:
    {
        Bullet();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BULLET_TEXT:
    {
        BulletText(("%s"), inst->text_content.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TEXT:
    {
        if (!inst->text_title.empty() && !inst->text_content.empty())
            Text((("%s %s")), inst->text_title.c_str(), inst->text_content.c_str());
        else if (!inst->text_content.empty())
            Text((("%s")), inst->text_content.c_str());
        else
            Text((("%s")), inst->text_title.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BUTTON:
    {
        if (Button(inst->button_title.c_str()))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::CHECKBOX:
    {
        std::string id = window_name + ("/") + inst->checkbox_title;
        auto it = checkbox_states.find(id);
        if (it == checkbox_states.end())
            it = checkbox_states.emplace(id, inst->checkbox_value).first;
        if (Checkbox(inst->checkbox_title.c_str(), &it->second))
            module::core::graphics::ui::c_ui::fire_callback_bool(inst->checkbox_callback, it->second);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::INPUT:
    {
        if (!inst->input_title.empty())
            Text((("%s")), inst->input_title.c_str());
        char buf[512];
        strncpy_s(buf, inst->input_text.c_str(), sizeof(buf) - 1);
        std::string label = (("##input") + std::to_string(reinterpret_cast<uintptr_t>(inst)));
        if (InputText(label.c_str(), buf, sizeof(buf), ImGuiInputTextFlags_EnterReturnsTrue))
        {
            inst->input_text = buf;
            module::core::graphics::ui::c_ui::fire_callback_str(inst->input_callback, inst->input_text);
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SLIDER:
    {
        std::string id = window_name + ("/") + inst->slider_title;
        if (inst->slider_int)
        {
            auto it = slider_int_states.find(id);
            if (it == slider_int_states.end())
                it = slider_int_states.emplace(id, static_cast<int>(inst->slider_value)).first;
            if (SliderInt(inst->slider_title.c_str(), &it->second, static_cast<int>(inst->slider_min),
                          static_cast<int>(inst->slider_max)))
                module::core::graphics::ui::c_ui::fire_callback_float(inst->slider_callback,
                                                                      static_cast<float>(it->second));
        }
        else
        {
            auto it = slider_states.find(id);
            if (it == slider_states.end())
                it = slider_states.emplace(id, inst->slider_value).first;
            if (SliderFloat(inst->slider_title.c_str(), &it->second, inst->slider_min, inst->slider_max))
                module::core::graphics::ui::c_ui::fire_callback_float(inst->slider_callback, it->second);
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::LISTBOX:
    {
        std::string id = window_name + ("/") + inst->listbox_title;
        if (!listbox_states.count(id))
            listbox_states[id] = inst->current_item - 1;
        int& sel = listbox_states[id];
        if (BeginListBox(inst->listbox_title.c_str(), ImVec2(200, 100)))
        {
            for (int i = 0; i < (int)inst->items.size(); i++)
            {
                if (Selectable(inst->items[i].c_str(), sel == i))
                {
                    sel = i;
                    module::core::graphics::ui::c_ui::fire_callback_int(inst->listbox_callback, sel + 1);
                }
                if (sel == i)
                    SetItemDefaultFocus();
            }
            EndListBox();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::COMBO:
    {
        std::string id = window_name + ("/") + inst->combo_title;
        if (!combo_states.count(id))
            combo_states[id] = inst->current_item - 1;
        int& sel = combo_states[id];
        std::vector<const char*> items_c;
        for (auto& item : inst->items)
            items_c.push_back(item.c_str());
        if (!items_c.empty())
        {
            if (Combo(inst->combo_title.c_str(), &sel, items_c.data(), (int)items_c.size()))
                module::core::graphics::ui::c_ui::fire_callback_int(inst->combo_callback, sel + 1);
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::COLOR_EDIT3:
    {
        if (ColorEdit3(inst->text_title.c_str(), inst->color))
            module::core::graphics::ui::c_ui::fire_callback_color(inst->color_callback, inst->color[0], inst->color[1],
                                                                  inst->color[2], inst->color[3]);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::COLOR_PICKER3:
    {
        if (ColorPicker3(inst->text_title.c_str(), inst->color))
            module::core::graphics::ui::c_ui::fire_callback_color(inst->color_callback, inst->color[0], inst->color[1],
                                                                  inst->color[2], inst->color[3]);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TREE_NODE_EX:
    {
        if (TreeNodeEx(inst->treename_title.c_str(), inst->table_flags))
        {
            module::core::graphics::ui::c_ui::fire_callback_void(inst->treenode_callback);
            TreePop();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::COLOR_PICKER:
    {
        if (ColorEdit4(inst->text_title.c_str(), inst->color))
            module::core::graphics::ui::c_ui::fire_callback_color(inst->color_callback, inst->color[0], inst->color[1],
                                                                  inst->color[2], inst->color[3]);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PROGRESS_BAR:
    {
        std::string overlay = std::to_string((int)(inst->progress_value * 100)) + ("%");
        ProgressBar(inst->progress_value, ImVec2(-1, 0), overlay.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SEPARATOR:
    {
        Separator();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SAME_LINE:
    {
        SameLine();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SPACING:
    {
        Spacing();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TREE_NODE:
    {
        if (TreeNode(inst->treename_title.c_str()))
        {
            module::core::graphics::ui::c_ui::fire_callback_void(inst->treenode_callback);
            TreePop();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TOOLTIP:
    {
        if (IsItemHovered())
        {
            BeginTooltip();
            Text(("%s"), inst->tooltip_text.c_str());
            EndTooltip();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::COLUMNS:
    {
        Columns(inst->columns_count);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::NEXT_COLUMN:
    {
        NextColumn();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SELECTABLE:
    {
        if (Selectable(inst->selectable_title.c_str(), inst->selectable_selected,
                       (ImGuiSelectableFlags)inst->selectable_flags))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->selectable_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_CURSOR_POS:
    {
        SetCursorPos(ImVec2(inst->window_pos[0], inst->window_pos[1]));
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_SCROLL_X:
    {
        SetScrollX(inst->float_value);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_SCROLL_Y:
    {
        SetScrollY(inst->float_value);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::IMAGE:
    case module::core::graphics::ui::ui_instruction_t::IMAGE_BUTTON:
    {
        // texture_ref is a registry-independent token; the resolver never
        // touches a lua_State. Passing nullptr enforces that contract.
        void* tex = module::core::graphics::ui::resolve_texture_ref
                        ? module::core::graphics::ui::resolve_texture_ref(nullptr, inst->texture_ref)
                        : nullptr;
        if (!tex)
            break;
        const ImVec2 size(inst->image_size[0], inst->image_size[1]);
        const ImVec2 uv0(inst->uv0[0], inst->uv0[1]);
        const ImVec2 uv1(inst->uv1[0], inst->uv1[1]);
        const ImVec4 tint(inst->tint[0], inst->tint[1], inst->tint[2], inst->tint[3]);
        const ImVec4 border(inst->border[0], inst->border[1], inst->border[2], inst->border[3]);
        if (inst->type == module::core::graphics::ui::ui_instruction_t::IMAGE)
        {
            Image(reinterpret_cast<ImTextureID>(tex), size, uv0, uv1, tint, border);
        }
        else if (ImageButton(reinterpret_cast<ImTextureID>(tex), size, uv0, uv1, -1, border, tint))
        {
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SMALL_BUTTON:
    {
        if (SmallButton(inst->button_title.c_str()))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::ARROW_BUTTON:
    {
        ArrowButton(inst->menu_title.c_str(), (ImGuiDir)inst->style_index);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::INVISIBLE_BUTTON:
    {
        if (InvisibleButton(inst->child_id.c_str(), ImVec2(inst->image_size[0], inst->image_size[1])))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_ITEM_TOOLTIP:
    {
        if (IsItemHovered())
        {
            BeginTooltip();
            TextUnformatted(inst->tooltip_text.c_str());
            EndTooltip();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_SET_BG_COLOR:
    {
        TableSetBgColor((ImGuiTableBgTarget)inst->table_flags,
                        GetColorU32(ImVec4(inst->color[0], inst->color[1], inst->color[2], inst->color[3])),
                        inst->columns_count);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_SET_COLUMN_ENABLED:
    {
        TableSetColumnEnabled(inst->columns_count, inst->window_flag);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_HEADER:
    {
        TableHeader(inst->menu_title.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_NEXT_ROW_FLAGS:
    {
        TableNextRow((ImGuiTableRowFlags)inst->table_flags, inst->float_value);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TAB_ITEM_BUTTON:
    {
        if (TabItemButton(inst->menu_title.c_str(), (ImGuiTabItemFlags)inst->table_flags))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BUTTON_EX:
    {
        if (ButtonEx(inst->button_title.c_str(), ImVec2(inst->image_size[0], inst->image_size[1]),
                     (ImGuiButtonFlags)inst->table_flags))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::ARROW_BUTTON_EX:
    {
        ArrowButtonEx(inst->menu_title.c_str(), (ImGuiDir)inst->style_index,
                      ImVec2(inst->image_size[0], inst->image_size[1]), (ImGuiButtonFlags)inst->table_flags);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_TOOLTIP_EX:
    {
        BeginTooltipEx((ImGuiTooltipFlags)inst->table_flags, (ImGuiWindowFlags)inst->style_index);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_GROUP:
    {
        BeginGroup();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_GROUP:
    {
        EndGroup();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_LIST_BOX:
    {
        g_listBoxOpenStack.push_back(
            BeginListBox(inst->menu_title.c_str(), ImVec2(inst->child_size[0], inst->child_size[1])));
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_LIST_BOX:
    {
        if (!g_listBoxOpenStack.empty())
        {
            if (g_listBoxOpenStack.back())
                EndListBox();
            g_listBoxOpenStack.pop_back();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_TOOLTIP:
    {
        BeginTooltip();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_TOOLTIP:
    {
        EndTooltip();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_ITEM_ALLOW_OVERLAP:
    {
        SetItemAllowOverlap();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_CURSOR_SCREEN_POS:
    {
        SetCursorScreenPos(ImVec2(inst->window_pos[0], inst->window_pos[1]));
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::OPEN_POPUP_ON_ITEM_CLICK:
    {
        OpenPopupOnItemClick(inst->menu_title.empty() ? nullptr : inst->menu_title.c_str(),
                             (ImGuiPopupFlags)inst->table_flags);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_TAB_ITEM_CLOSED:
    {
        SetTabItemClosed(inst->menu_title.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_DRAG_SOURCE:
    {
        const bool open = BeginDragDropSource(inst->table_flags);
        g_dragSourceStack.push_back(open);
        {
            std::lock_guard<std::mutex> lock(g_popupMutex);
            g_popupOpen[std::string("drag:") + window_name] = open;
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_DRAG_SOURCE:
    {
        if (!g_dragSourceStack.empty())
        {
            if (g_dragSourceStack.back())
                EndDragDropSource();
            g_dragSourceStack.pop_back();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_DRAG_PAYLOAD:
    {
        if (!g_dragSourceStack.empty() && g_dragSourceStack.back())
            SetDragDropPayload(inst->menu_title.c_str(), inst->text_content.data(), inst->text_content.size());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_DRAG_TARGET:
    {
        const bool open = BeginDragDropTarget();
        g_dragTargetStack.push_back(open);
        {
            std::lock_guard<std::mutex> lock(g_popupMutex);
            g_popupOpen[std::string("target:") + window_name] = open;
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_DRAG_TARGET:
    {
        if (!g_dragTargetStack.empty())
        {
            if (g_dragTargetStack.back())
                EndDragDropTarget();
            g_dragTargetStack.pop_back();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::ALIGN_TEXT:
    {
        AlignTextToFramePadding();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SLIDER_ANGLE:
    {
        std::string id = window_name + ("/angle/") + inst->slider_title;
        float& rad = slider_states[id];
        if (SliderAngle(inst->slider_title.c_str(), &rad, inst->slider_min, inst->slider_max))
            module::core::graphics::ui::c_ui::fire_callback_float(inst->slider_callback, rad);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::CALC_TEXT_SIZE:
    {
        const ImVec2 sz = CalcTextSize(inst->text_content.c_str());
        std::lock_guard<std::mutex> lock(g_popupMutex);
        g_textSizes[inst->text_content] = {sz.x, sz.y};
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::DRAW_CIRCLE:
    case module::core::graphics::ui::ui_instruction_t::DRAW_CIRCLE_FILLED:
    {
        ImDrawList* dl = GetWindowDrawList();
        const ImVec2 center(inst->window_pos[0], inst->window_pos[1]);
        const ImU32 col = GetColorU32(ImVec4(inst->color[0], inst->color[1], inst->color[2], inst->color[3]));
        if (inst->type == module::core::graphics::ui::ui_instruction_t::DRAW_CIRCLE)
            dl->AddCircle(center, inst->float_value, col, 0, 1.5f);
        else
            dl->AddCircleFilled(center, inst->float_value, col);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::DRAW_LINE:
    {
        ImDrawList* dl = GetWindowDrawList();
        const ImU32 col = GetColorU32(ImVec4(inst->color[0], inst->color[1], inst->color[2], inst->color[3]));
        dl->AddLine(ImVec2(inst->window_pos[0], inst->window_pos[1]), ImVec2(inst->image_size[0], inst->image_size[1]),
                    col, 1.5f);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::DRAW_RECT:
    case module::core::graphics::ui::ui_instruction_t::DRAW_RECT_FILLED:
    {
        ImDrawList* dl = GetWindowDrawList();
        const ImU32 col = GetColorU32(ImVec4(inst->color[0], inst->color[1], inst->color[2], inst->color[3]));
        const ImVec2 p1(inst->window_pos[0], inst->window_pos[1]);
        const ImVec2 p2(inst->image_size[0], inst->image_size[1]);
        if (inst->type == module::core::graphics::ui::ui_instruction_t::DRAW_RECT)
            dl->AddRect(p1, p2, col, 0.f, 0, 1.5f);
        else
            dl->AddRectFilled(p1, p2, col);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::DRAW_TEXT:
    {
        ImDrawList* dl = GetWindowDrawList();
        const ImU32 col = GetColorU32(ImVec4(inst->color[0], inst->color[1], inst->color[2], inst->color[3]));
        dl->AddText(ImVec2(inst->window_pos[0], inst->window_pos[1]), col, inst->text_content.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::DOCK_SPACE:
    {
        DockSpace(GetID(inst->menu_title.c_str()), ImVec2(inst->window_size[0], inst->window_size[1]),
                  (ImGuiDockNodeFlags)inst->table_flags);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::ACCEPT_DRAG_PAYLOAD:
    {
        const ImGuiPayload* payload = AcceptDragDropPayload(inst->menu_title.c_str(), inst->table_flags);
        if (payload && payload->Data && payload->DataSize > 0)
        {
            std::lock_guard<std::mutex> lock(g_popupMutex);
            g_payloads[inst->menu_title] =
                std::string(static_cast<const char*>(payload->Data), (size_t)payload->DataSize);
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::GET_STYLE_COLOR:
    {
        if (inst->style_index >= 0 && inst->style_index < ImGuiCol_COUNT)
        {
            const ImVec4 col = GetStyleColorVec4((ImGuiCol)inst->style_index);
            std::lock_guard<std::mutex> lock(g_popupMutex);
            g_styleColors[inst->style_index][0] = col.x;
            g_styleColors[inst->style_index][1] = col.y;
            g_styleColors[inst->style_index][2] = col.z;
            g_styleColors[inst->style_index][3] = col.w;
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::INPUT_MULTILINE:
    {
        char buf[512];
        strncpy_s(buf, inst->input_text.c_str(), sizeof(buf) - 1);
        if (InputTextMultiline(inst->input_title.c_str(), buf, sizeof(buf), ImVec2(0, 0)))
        {
            inst->input_text = buf;
            module::core::graphics::ui::c_ui::fire_callback_str(inst->input_callback, inst->input_text);
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::INPUT_WITH_HINT:
    {
        char buf[512] = {};
        if (InputTextWithHint(inst->input_title.c_str(), inst->text_title.c_str(), buf, sizeof(buf)))
            module::core::graphics::ui::c_ui::fire_callback_str(inst->input_callback, buf);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::COLOR_BUTTON:
    {
        if (ColorButton(inst->text_title.c_str(),
                        ImVec4(inst->color[0], inst->color[1], inst->color[2], inst->color[3])))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SEPARATOR_TEXT:
    {
        // This ImGui version has no SeparatorText: draw the text and a
        // separator instead of silently dropping the instruction.
        TextUnformatted(inst->text_title.c_str());
        Separator();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::INDENT:
    {
        Indent();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::UNINDENT:
    {
        Unindent();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_NEXT_ITEM_OPEN:
    {
        SetNextItemOpen(inst->window_flag);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_SCROLL_HERE_Y:
    {
        SetScrollHereY(inst->float_value);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_ITEM_DEFAULT_FOCUS:
    {
        SetItemDefaultFocus();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::STYLE_COLORS:
    {
        switch (inst->style_index)
        {
        case 0:
            StyleColorsDark();
            break;
        case 1:
            StyleColorsClassic();
            break;
        case 2:
            StyleColorsLight();
            break;
        default:
            break;
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::RADIO:
    {
        if (RadioButton(inst->radio_title.c_str(), inst->radio_selected))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->radio_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PLOT_LINES:
    {
        if (!inst->plot_values.empty())
            PlotLines(inst->plot_title.c_str(), inst->plot_values.data(), (int)inst->plot_values.size(), 0, nullptr,
                      inst->plot_min, inst->plot_max);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PLOT_HISTOGRAM:
    {
        if (!inst->plot_values.empty())
            PlotHistogram(inst->plot_title.c_str(), inst->plot_values.data(), (int)inst->plot_values.size(), 0, nullptr,
                          inst->plot_min, inst->plot_max);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_FONT:
    {
        ImFont* f = inst->font_ptr ? static_cast<ImFont*>(inst->font_ptr) : nullptr;
        ImFontAtlas* fonts = GetIO().Fonts;
        if (!f && fonts && !inst->font_name.empty())
        {
            for (int i = 0; i < fonts->Fonts.Size; ++i)
            {
                ImFont* candidate = fonts->Fonts[i];
                if (candidate && candidate->ConfigData && candidate->ConfigData->Name[0] &&
                    inst->font_name == candidate->ConfigData->Name)
                {
                    f = candidate;
                    break;
                }
            }
        }
        if (!f && fonts && inst->font_index >= 0 && inst->font_index < fonts->Fonts.Size)
            f = fonts->Fonts[inst->font_index];
        if (f)
            PushFont(f);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_FONT:
    {
        PopFont();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_STYLE_COLOR:
    {
        PushStyleColor(inst->style_index,
                       ImVec4(inst->style_color[0], inst->style_color[1], inst->style_color[2], inst->style_color[3]));
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_STYLE_COLOR:
    {
        PopStyleColor(inst->pop_count);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_CHILD:
    {
        BeginChild(inst->child_id.c_str(), ImVec2(inst->child_size[0], inst->child_size[1]), inst->child_border,
                   (ImGuiWindowFlags)inst->child_flags);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_CHILD:
    {
        EndChild();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_ITEM_WIDTH:
    {
        PushItemWidth(inst->item_width);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_ITEM_WIDTH:
    {
        PopItemWidth();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_NEXT_ITEM_WIDTH:
    {
        SetNextItemWidth(inst->item_width);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_MENU_BAR:
    {
        g_menuBarOpen = BeginMenuBar();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_MENU_BAR:
    {
        if (g_menuBarOpen)
            EndMenuBar();
        g_menuBarOpen = false;
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_MENU:
    {
        g_menuOpen.push_back(ImGui::BeginMenu(inst->menu_title.c_str()));
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_MENU:
    {
        // Qualified: user32 also exports EndMenu, which makes an unqualified
        // call ambiguous under `using namespace ImGui`.
        if (!g_menuOpen.empty())
        {
            if (g_menuOpen.back())
                ImGui::EndMenu();
            g_menuOpen.pop_back();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::MENU_ITEM:
    {
        if (MenuItem(inst->menu_title.c_str()))
            module::core::graphics::ui::c_ui::fire_callback_void(inst->button_callback);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_TABLE:
    {
        const bool open = BeginTable(inst->table_id.c_str(), inst->table_columns, (ImGuiTableFlags)inst->table_flags);
        g_tableOpen.push_back(open);
        if (open)
        {
            std::lock_guard<std::mutex> lock(g_tableStateMutex);
            TableState& st = g_tableState[window_name];
            st.columnCount = inst->table_columns;
            st.currentColumn = -1;
            st.rowIndex = -1;
            st.columnNames.clear();
            st.columnFlagsList.clear();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_TABLE:
    {
        if (!g_tableOpen.empty())
        {
            if (g_tableOpen.back())
                EndTable();
            g_tableOpen.pop_back();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_NEXT_ROW:
    {
        TableNextRow();
        std::lock_guard<std::mutex> lock(g_tableStateMutex);
        TableState& st = g_tableState[window_name];
        ++st.rowIndex;
        st.currentColumn = -1;
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_NEXT_COLUMN:
    {
        TableNextColumn();
        std::lock_guard<std::mutex> lock(g_tableStateMutex);
        TableState& st = g_tableState[window_name];
        ++st.currentColumn;
        st.columnFlags = (int)TableGetColumnFlags();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_SET_COLUMN_INDEX:
    {
        TableSetColumnIndex((int)inst->style_index);
        std::lock_guard<std::mutex> lock(g_tableStateMutex);
        TableState& st = g_tableState[window_name];
        st.currentColumn = (int)inst->style_index;
        st.columnFlags = (int)TableGetColumnFlags();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_SETUP_SCROLL_FREEZE:
    {
        TableSetupScrollFreeze(inst->columns_count, inst->table_columns);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_CLIP_RECT:
    {
        PushClipRect(ImVec2(inst->window_pos[0], inst->window_pos[1]),
                     ImVec2(inst->window_size[0], inst->window_size[1]), inst->window_flag);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_CLIP_RECT:
    {
        PopClipRect();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_SCROLL_HERE_X:
    {
        SetScrollHereX(inst->float_value);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_ALLOW_KEYBOARD_FOCUS:
    {
        PushAllowKeyboardFocus(inst->window_flag);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_ALLOW_KEYBOARD_FOCUS:
    {
        PopAllowKeyboardFocus();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_SETUP_COLUMN:
    {
        TableSetupColumn(inst->column_name.c_str(), (ImGuiTableColumnFlags)inst->table_flags, inst->float_value);
        std::lock_guard<std::mutex> lock(g_tableStateMutex);
        TableState& st = g_tableState[window_name];
        st.columnNames.push_back(inst->column_name);
        st.columnFlagsList.push_back((int)TableGetColumnFlags((int)st.columnNames.size()));
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TABLE_HEADERS_ROW:
    {
        TableHeadersRow();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::OPEN_POPUP:
    {
        OpenPopup(inst->menu_title.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_POPUP:
    {
        const bool open = BeginPopup(inst->menu_title.c_str());
        g_popupOpenStack.push_back(open);
        {
            std::lock_guard<std::mutex> lock(g_popupMutex);
            g_popupOpen[inst->menu_title] = open;
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_POPUP:
    {
        if (!g_popupOpenStack.empty())
        {
            if (g_popupOpenStack.back())
                EndPopup();
            g_popupOpenStack.pop_back();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::CLOSE_CURRENT_POPUP:
    {
        CloseCurrentPopup();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_TEXT_WRAP:
    {
        PushTextWrapPos(inst->float_value);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_TEXT_WRAP:
    {
        PopTextWrapPos();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::KEYBOARD_FOCUS:
    {
        SetKeyboardFocusHere();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::DRAG_FLOAT:
    {
        std::string id = window_name + ("/drag/") + inst->slider_title;
        float& v = slider_states[id];
        if (DragFloat(inst->slider_title.c_str(), &v, 0.1f, inst->slider_min, inst->slider_max))
            module::core::graphics::ui::c_ui::fire_callback_float(inst->slider_callback, v);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::DRAG_INT:
    {
        std::string id = window_name + ("/dragi/") + inst->slider_title;
        int& v = combo_states[id];
        if (DragInt(inst->slider_title.c_str(), &v, 1, (int)inst->slider_min, (int)inst->slider_max))
            module::core::graphics::ui::c_ui::fire_callback_int(inst->slider_callback, v);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::INPUT_FLOAT:
    {
        std::string id = window_name + ("/inf/") + inst->input_title;
        float& v = slider_states[id];
        if (InputFloat(inst->input_title.c_str(), &v))
            module::core::graphics::ui::c_ui::fire_callback_float(inst->input_callback, v);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::INPUT_INT:
    {
        std::string id = window_name + ("/ini/") + inst->input_title;
        int& v = combo_states[id];
        if (InputInt(inst->input_title.c_str(), &v))
            module::core::graphics::ui::c_ui::fire_callback_int(inst->input_callback, v);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::GET_ID:
    {
        const uint32_t id = GetID(inst->menu_title.c_str());
        std::lock_guard<std::mutex> lock(g_popupMutex);
        g_ids[inst->menu_title] = id;
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::TEXT_EX:
    {
        TextUnformatted(inst->text_title.c_str());
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_POPUP_CONTEXT:
    {
        const char* id = inst->menu_title.empty() ? nullptr : inst->menu_title.c_str();
        bool open = false;
        if (inst->style_index == 1)
            open = BeginPopupContextWindow(id, (ImGuiPopupFlags)inst->table_flags);
        else if (inst->style_index == 2)
            open = BeginPopupContextVoid(id, (ImGuiPopupFlags)inst->table_flags);
        else
            open = BeginPopupContextItem(id, (ImGuiPopupFlags)inst->table_flags);
        g_popupOpenStack.push_back(open);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_COMBO:
    {
        const bool open = BeginCombo(inst->menu_title.c_str(), inst->text_title.c_str());
        g_comboOpenStack.push_back(open);
        {
            std::lock_guard<std::mutex> lock(g_popupMutex);
            g_popupOpen[("combo:") + inst->menu_title] = open;
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_COMBO:
    {
        if (!g_comboOpenStack.empty())
        {
            if (g_comboOpenStack.back())
                EndCombo();
            g_comboOpenStack.pop_back();
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_ITEM_FLAG:
    {
        PushItemFlag((ImGuiItemFlags)inst->style_index, inst->window_flag);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_ITEM_FLAG:
    {
        PopItemFlag();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::SET_MOUSE_CURSOR:
    {
        SetMouseCursor((ImGuiMouseCursor)inst->style_index);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_POPUP_MODAL:
    {
        bool open = inst->window_flag;
        const bool shown = BeginPopupModal(inst->menu_title.c_str(), &open);
        g_popupOpenStack.push_back(shown);
        {
            std::lock_guard<std::mutex> lock(g_popupMutex);
            g_popupOpen[inst->menu_title] = shown;
        }
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::BEGIN_MAIN_MENU_BAR:
    {
        g_mainMenuBarOpen = BeginMainMenuBar();
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::END_MAIN_MENU_BAR:
    {
        if (g_mainMenuBarOpen)
            EndMainMenuBar();
        g_mainMenuBarOpen = false;
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::PUSH_STYLE_VAR:
    {
        if (inst->style_var_is_vec)
            PushStyleVar((ImGuiStyleVar)inst->style_var_index, ImVec2(inst->style_var_vec[0], inst->style_var_vec[1]));
        else
            PushStyleVar((ImGuiStyleVar)inst->style_var_index, inst->style_var_value);
        break;
    }
    case module::core::graphics::ui::ui_instruction_t::POP_STYLE_VAR:
    {
        PopStyleVar(inst->pop_count);
        break;
    }
    default:
        break;
    }

    // Per-item hover state for ImGui.IsItemHovered: only item-producing
    // instructions get an entry, and entries are ordinal-matched with the
    // Lua build order (one-frame stale by design).
    bool isItem = false;
    switch (inst->type)
    {
    case module::core::graphics::ui::ui_instruction_t::BUTTON:
    case module::core::graphics::ui::ui_instruction_t::CHECKBOX:
    case module::core::graphics::ui::ui_instruction_t::INPUT:
    case module::core::graphics::ui::ui_instruction_t::SLIDER:
    case module::core::graphics::ui::ui_instruction_t::LISTBOX:
    case module::core::graphics::ui::ui_instruction_t::COMBO:
    case module::core::graphics::ui::ui_instruction_t::COLOR_PICKER:
    case module::core::graphics::ui::ui_instruction_t::SELECTABLE:
    case module::core::graphics::ui::ui_instruction_t::RADIO:
    case module::core::graphics::ui::ui_instruction_t::MENU_ITEM:
    case module::core::graphics::ui::ui_instruction_t::TABITEM:
    case module::core::graphics::ui::ui_instruction_t::DRAG_FLOAT:
    case module::core::graphics::ui::ui_instruction_t::DRAG_INT:
    case module::core::graphics::ui::ui_instruction_t::INPUT_FLOAT:
    case module::core::graphics::ui::ui_instruction_t::INPUT_INT:
    case module::core::graphics::ui::ui_instruction_t::IMAGE_BUTTON:
    case module::core::graphics::ui::ui_instruction_t::TAB_ITEM_BUTTON:
    case module::core::graphics::ui::ui_instruction_t::SMALL_BUTTON:
    case module::core::graphics::ui::ui_instruction_t::ARROW_BUTTON:
    case module::core::graphics::ui::ui_instruction_t::INVISIBLE_BUTTON:
        isItem = true;
        break;
    default:
        break;
    }
    if (isItem)
    {
        ItemState st;
        const ImVec2 mn = GetItemRectMin();
        const ImVec2 mx = GetItemRectMax();
        st.minX = mn.x;
        st.minY = mn.y;
        st.maxX = mx.x;
        st.maxY = mx.y;
        st.hover = IsItemHovered() ? 1 : 0;
        st.active = IsItemActive() ? 1 : 0;
        st.clicked = IsItemClicked() ? 1 : 0;
        st.edited = IsItemEdited() ? 1 : 0;
        st.focused = IsItemFocused() ? 1 : 0;
        st.visible = IsItemVisible() ? 1 : 0;
        st.activated = IsItemActivated() ? 1 : 0;
        st.deactivated = IsItemDeactivated() ? 1 : 0;
        st.deactivatedAfterEdit = IsItemDeactivatedAfterEdit() ? 1 : 0;
        st.toggledOpen = IsItemToggledOpen() ? 1 : 0;
        std::lock_guard<std::mutex> lock(g_itemMutex);
        g_items[window_name].push_back(st);
    }
}

bool module::core::graphics::ui::c_ui::has_lua_ui_windows()
{
    std::lock_guard<std::mutex> lock(module::core::graphics::ui::ui_queue_mutex);
    return !module::core::graphics::ui::ui_queue.empty();
}

void module::core::graphics::ui::c_ui::draw_lua_ui()
{
    using namespace ImGui;
    std::lock_guard<std::mutex> queueLock(module::core::graphics::ui::ui_queue_mutex);
    if (module::core::graphics::ui::ui_queue.empty())
        return;
    std::unordered_map<std::string, std::vector<module::core::graphics::ui::ui_instruction_t*>> window_map;
    for (auto& inst : ui_queue)
        window_map[inst.ui_title].push_back(&inst);
    for (auto& [window_name, instructions] : window_map)
    {
        g_menuOpen.clear();
        g_tableOpen.clear();
        g_popupOpenStack.clear();
        g_listBoxOpenStack.clear();
        g_comboOpenStack.clear();
        g_dragSourceStack.clear();
        g_dragTargetStack.clear();
        g_menuBarOpen = false;
        g_mainMenuBarOpen = false;
        {
            std::lock_guard<std::mutex> itemLock(g_itemMutex);
            g_items[window_name].clear();
            WindowState ws;
            ws.focused = IsWindowFocused();
            ws.hovered = IsWindowHovered();
            ws.appearing = IsWindowAppearing();
            ws.collapsed = IsWindowCollapsed();
            g_windowState[window_name] = ws;
        }
        g_fontSize.store(GetFontSize(), std::memory_order_relaxed);
        g_textLineHeight.store(GetTextLineHeight(), std::memory_order_relaxed);
        {
            const ImVec2 wp = GetWindowPos();
            const ImVec2 ws = GetWindowSize();
            g_winPosX.store(wp.x, std::memory_order_relaxed);
            g_winPosY.store(wp.y, std::memory_order_relaxed);
            g_winW.store(ws.x, std::memory_order_relaxed);
            g_winH.store(ws.y, std::memory_order_relaxed);
        }
        // Window-level settings must be applied before Begin.
        for (auto* pre : instructions)
        {
            if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_WINDOW_SIZE)
                SetNextWindowSize(ImVec2(pre->window_size[0], pre->window_size[1]), (ImGuiCond)pre->window_cond);
            else if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_WINDOW_POS)
                SetNextWindowPos(ImVec2(pre->window_pos[0], pre->window_pos[1]), (ImGuiCond)pre->window_cond,
                                 ImVec2(pre->window_pivot[0], pre->window_pivot[1]));
            else if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_WINDOW_COLLAPSED)
                SetNextWindowCollapsed(pre->window_flag);
            else if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_WINDOW_FOCUS)
                SetNextWindowFocus();
            else if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_WINDOW_BG_ALPHA)
                SetNextWindowBgAlpha(pre->float_value);
            else if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_WINDOW_CONTENT_SIZE)
                SetNextWindowContentSize(ImVec2(pre->window_size[0], pre->window_size[1]));
            else if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_NEXT_WINDOW_SCROLL)
                SetNextWindowScroll(ImVec2(pre->window_pos[0], pre->window_pos[1]));
            else if (pre->type == module::core::graphics::ui::ui_instruction_t::SET_WINDOW_SIZE_CONSTRAINTS)
                SetNextWindowSizeConstraints(ImVec2(pre->window_pos[0], pre->window_pos[1]),
                                             ImVec2(pre->window_size[0], pre->window_size[1]), nullptr, nullptr);
        }
        if (!Begin(window_name.c_str()))
        {
            End();
            continue;
        }
        snapshot_lua_window_state();
        // Sequential replay: tab bars open in place, and only the selected
        // tab's content renders. A closed popup's contents are skipped until
        // their matching EndPopup.
        using Type = module::core::graphics::ui::ui_instruction_t::Type;
        int popupSkip = 0;
        int collapseSkip = 0;
        bool tabBarOpen = false;
        bool tabOpen = false;
        bool tabSelected = false;
        for (auto* inst : instructions)
        {
            if (inst->type == Type::TABBAR)
            {
                if (tabOpen)
                {
                    EndTabItem();
                    tabOpen = false;
                }
                if (tabBarOpen)
                    EndTabBar();
                tabBarOpen = BeginTabBar(inst->tabbar_title.c_str());
                tabSelected = false;
                continue;
            }
            if (inst->type == Type::TABITEM)
            {
                if (!tabBarOpen)
                    continue;
                if (tabOpen)
                {
                    EndTabItem();
                    tabOpen = false;
                }
                tabOpen = BeginTabItem(inst->tabitem_title.c_str()) != 0;
                tabSelected = tabOpen;
                continue;
            }
            if (tabBarOpen && !tabSelected)
                continue; // content of a tab that is not selected

            const bool isPopupBegin = inst->type == Type::BEGIN_POPUP || inst->type == Type::BEGIN_POPUP_MODAL ||
                                      inst->type == Type::BEGIN_POPUP_CONTEXT;
            const bool isBlockBegin = isPopupBegin || inst->type == Type::BEGIN_COMBO;
            const bool isBlockEnd = inst->type == Type::END_POPUP || inst->type == Type::END_COMBO;
            if (popupSkip > 0)
            {
                if (isBlockBegin)
                    ++popupSkip;
                else if (isBlockEnd)
                {
                    --popupSkip;
                    if (popupSkip == 0)
                        render_instruction(inst, window_name);
                }
                continue;
            }
            if (inst->type == Type::TREE_NODE_BEGIN)
            {
                if (collapseSkip > 0)
                {
                    ++collapseSkip;
                }
                else if (!TreeNode(inst->treename_title.c_str()))
                {
                    collapseSkip = 1;
                }
                continue;
            }
            if (inst->type == Type::TREE_NODE_END)
            {
                if (collapseSkip > 1)
                    --collapseSkip;
                else if (collapseSkip == 1)
                    collapseSkip = 0;
                else
                    TreePop();
                continue;
            }
            if (collapseSkip > 0)
                continue;
            render_instruction(inst, window_name);
            if (isPopupBegin && !g_popupOpenStack.empty() && !g_popupOpenStack.back())
                popupSkip = 1;
            else if (inst->type == Type::BEGIN_COMBO && !g_comboOpenStack.empty() && !g_comboOpenStack.back())
                popupSkip = 1;
        }
        if (tabOpen)
            EndTabItem();
        if (tabBarOpen)
            EndTabBar();
        g_scrollX.store(GetScrollX(), std::memory_order_relaxed);
        g_scrollY.store(GetScrollY(), std::memory_order_relaxed);
        {
            const ImVec2 cm = GetContentRegionMax();
            const ImVec2 cs = GetCursorStartPos();
            g_contentMaxX.store(cm.x, std::memory_order_relaxed);
            g_contentMaxY.store(cm.y, std::memory_order_relaxed);
            g_cursorStartX.store(cs.x, std::memory_order_relaxed);
            g_cursorStartY.store(cs.y, std::memory_order_relaxed);
            g_scrollMaxX.store(GetScrollMaxX(), std::memory_order_relaxed);
            g_scrollMaxY.store(GetScrollMaxY(), std::memory_order_relaxed);
        }
        End();
    }

    g_frameH.store(GetFrameHeight(), std::memory_order_relaxed);
    g_frameHS.store(GetFrameHeightWithSpacing(), std::memory_order_relaxed);
    g_textLineSpacing.store(GetTextLineHeightWithSpacing(), std::memory_order_relaxed);
    g_anyItem[0].store(IsAnyItemHovered() ? 1 : 0, std::memory_order_relaxed);
    g_anyItem[1].store(IsAnyItemActive() ? 1 : 0, std::memory_order_relaxed);
    g_anyItem[2].store(IsAnyItemFocused() ? 1 : 0, std::memory_order_relaxed);
    g_mouseCursor.store((int)GetMouseCursor(), std::memory_order_relaxed);
}

namespace ImGui::notify_host
{
float g_scale = 1.0f;
// Legacy main-panel rect fields, kept so existing wiring stays valid; toast
// placement uses the viewport rect only (see imgui_notify.h).
float g_win_x = 0.0f, g_win_y = 0.0f, g_win_w = 0.0f, g_win_h = 0.0f;
DrawIconFn g_draw_icon = nullptr;
int g_icon_info = 0, g_icon_success = 0, g_icon_warn = 0, g_icon_error = 0;
} // namespace ImGui::notify_host

namespace
{
using namespace module::core::graphics::ui;
// BlazeUI palette — runtime theme globals updated by apply_theme_palette().
ImU32 kBgBlack = IM_COL32(14, 15, 19, 255);
ImU32 kBgSurface = IM_COL32(14, 15, 19, 255);
ImU32 kBgActive = IM_COL32(58, 59, 64, 255);
ImU32 kBgHover = IM_COL32(45, 46, 52, 255);
ImU32 kBgPrimary = IM_COL32(255, 255, 255, 255);
ImU32 kBgPrimaryHover = IM_COL32(228, 230, 239, 255);
ImU32 kBorder = IM_COL32(43, 44, 48, 255);
ImU32 kBorderStrong = IM_COL32(50, 51, 56, 255);
ImU32 kTextPrimary = IM_COL32(255, 255, 255, 255);
ImU32 kTextSecondary = IM_COL32(210, 211, 220, 255);
ImU32 kTextMuted = IM_COL32(142, 144, 156, 255);
ImU32 kBlue = IM_COL32(255, 255, 255, 255);
ImU32 kGreen = IM_COL32(74, 222, 128, 255);
ImU32 kRed = IM_COL32(240, 106, 120, 255);
ImU32 kAccent = IM_COL32(255, 255, 255, 255);
ImU32 kAccentHover = IM_COL32(228, 230, 239, 255);
ImU32 kAccentPressed = IM_COL32(224, 224, 224, 255);
ImU32 kAccentSoft = IM_COL32(58, 59, 64, 255);
ImU32 kAccentDim = IM_COL32(140, 141, 150, 255);
ImU32 kAccentSubtle = IM_COL32(58, 59, 64, 255);
ImU32 kAccentBorder = IM_COL32(255, 255, 255, 255);
ImU32 kOnAccent = IM_COL32(17, 18, 24, 255);
ImU32 kTitlebar = IM_COL32(14, 15, 19, 255);
ImU32 kExecTop = IM_COL32(255, 255, 255, 255);
ImU32 kExecBottom = IM_COL32(255, 255, 255, 255);
ImU32 kExecHoverTop = IM_COL32(228, 230, 239, 255);
ImU32 kExecHoverBottom = IM_COL32(228, 230, 239, 255);
ImU32 kExecActiveTop = IM_COL32(224, 224, 224, 255);
ImU32 kExecActiveBottom = IM_COL32(224, 224, 224, 255);

// Shell / card surfaces.
ImU32 kShellTop = IM_COL32(14, 15, 19, 255);
ImU32 kShellBottom = IM_COL32(14, 15, 19, 255);
ImU32 kPaneBg = IM_COL32(14, 15, 19, 255);
ImU32 kSidebarBg = IM_COL32(21, 22, 28, 255);
ImU32 kCardBg = IM_COL32(11, 12, 15, 255);
ImU32 kEditorBg = IM_COL32(9, 10, 13, 255);
ImU32 kInputBg = IM_COL32(34, 36, 44, 255);
ImU32 kRaisedBg = IM_COL32(44, 46, 56, 255);
ImU32 kToggleOff = IM_COL32(35, 36, 42, 255);
ImU32 kToggleKnobOff = IM_COL32(93, 95, 107, 255);
ImU32 kToggleKnobOn = IM_COL32(255, 255, 255, 255);
// Frosted glass surface colors (with alpha from tokens.json -> glass).
ImU32 kGlassShell = IM_COL32(11, 12, 15, 158);
ImU32 kGlassMain = IM_COL32(14, 15, 19, 194);
ImU32 kGlassSidebar = IM_COL32(21, 22, 28, 214);
ImU32 kGlassDrawer = IM_COL32(18, 19, 24, 199);
ImU32 kGlassCard = IM_COL32(11, 12, 15, 209);
ImU32 kGlassEditor = IM_COL32(9, 10, 13, 219);
ImU32 kGlassControl = IM_COL32(34, 36, 44, 224);
ImU32 kGlassPopup = IM_COL32(25, 26, 34, 224);
// BlazeUI extras (tokens.json colors + derived surfaces).
ImU32 kRowLine = IM_COL32(32, 33, 41, 255);
ImU32 kPanelHeadBg = IM_COL32(34, 35, 43, 184);
ImU32 kAccentLight = IM_COL32(255, 255, 255, 255);
ImU32 kSliderTrack = IM_COL32(43, 44, 56, 255);
ImU32 kToggleTrackOn = IM_COL32(45, 41, 82, 255);
ImU32 kSecHead = IM_COL32(168, 171, 185, 255);
ImU32 kTextDim = IM_COL32(90, 93, 107, 255);
constexpr ImU32 kBlazeDanger = IM_COL32(0xF0, 0x6A, 0x78, 0xFF);
constexpr ImU32 kBlazeDangerBg = IM_COL32(0x35, 0x23, 0x2C, 0xFF);
constexpr ImU32 kBlazeDangerBgHover = IM_COL32(0x43, 0x2A, 0x35, 0xFF);
constexpr ImU32 kBlazeSuccess = IM_COL32(0x4A, 0xDE, 0x80, 0xFF);
constexpr ImU32 kBlazeWarn = IM_COL32(0xF5, 0xB9, 0x4C, 0xFF);
constexpr ImU32 kBlazeTeal = IM_COL32(0x4F, 0xD1, 0xC5, 0xFF);
constexpr ImU32 kBlazeWarnBg = IM_COL32(0x35, 0x2D, 0x1F, 0xFF);
constexpr ImU32 kBlazeErrorBg = IM_COL32(0x38, 0x22, 0x2B, 0xFF);
constexpr ImU32 kBlazeOkBg = IM_COL32(0x1E, 0x33, 0x2B, 0xFF);
constexpr ImU32 kBlazeKeyBg = IM_COL32(0x38, 0x2C, 0x22, 0xFF);

inline ImU32 mix_color(ImU32 a, ImU32 b, float t)
{
    t = ImClamp(t, 0.0f, 1.0f);
    const int ar = (a >> IM_COL32_R_SHIFT) & 0xFF, ag = (a >> IM_COL32_G_SHIFT) & 0xFF,
              ab = (a >> IM_COL32_B_SHIFT) & 0xFF, aa = (a >> IM_COL32_A_SHIFT) & 0xFF;
    const int br = (b >> IM_COL32_R_SHIFT) & 0xFF, bg = (b >> IM_COL32_G_SHIFT) & 0xFF,
              bb = (b >> IM_COL32_B_SHIFT) & 0xFF, ba = (b >> IM_COL32_A_SHIFT) & 0xFF;
    return IM_COL32(static_cast<int>(ar + (br - ar) * t + 0.5f), static_cast<int>(ag + (bg - ag) * t + 0.5f),
                    static_cast<int>(ab + (bb - ab) * t + 0.5f), static_cast<int>(aa + (ba - aa) * t + 0.5f));
}

inline ImU32 with_alpha(ImU32 c, float a)
{
    const int alpha = static_cast<int>(((c >> IM_COL32_A_SHIFT) & 0xFF) * ImClamp(a, 0.0f, 1.0f) + 0.5f);
    return (c & ~IM_COL32_A_MASK) | (static_cast<ImU32>(alpha) << IM_COL32_A_SHIFT);
}

void apply_theme_palette()
{
    const auto& d = blaze::g;
    kBgBlack = d.card_dark;
    kBgSurface = d.main;
    kBgActive = d.bg_row_active;
    kBgHover = d.bg_row_hover;
    kBgPrimary = d.accent;
    kBgPrimaryHover = d.accent_hover;
    kBorder = d.border_subtle;
    kBorderStrong = d.border_control;
    kTextPrimary = d.text;
    kTextSecondary = d.secondary;
    kTextMuted = d.muted;
    kBlue = d.accent_light;
    kAccent = d.accent;
    kAccentHover = d.accent_hover;
    kAccentPressed = d.accent_pressed;
    kAccentSoft = d.accent_soft;
    kAccentDim = mix_color(d.accent, d.side, 0.45f);
    kAccentSubtle = d.accent_soft;
    kAccentBorder = d.accent;
    kOnAccent = d.on_accent;
    kTitlebar = d.main;
    kExecTop = d.accent;
    kExecBottom = d.accent;
    kExecHoverTop = d.accent_hover;
    kExecHoverBottom = d.accent_hover;
    kExecActiveTop = d.accent_pressed;
    kExecActiveBottom = d.accent_pressed;
    kShellTop = d.main;
    kShellBottom = d.main;
    kPaneBg = d.main;
    kSidebarBg = d.side;
    kCardBg = d.card_dark;
    kEditorBg = d.editor_dark;
    kInputBg = d.bg_control;
    kRaisedBg = d.bg_control_hover;
    kToggleOff = d.toggle_track_off;
    kToggleKnobOff = d.toggle_knob_off;
    kToggleKnobOn = d.accent;
    kGlassShell = d.shell_glass;
    kGlassMain = d.main_glass;
    kGlassSidebar = d.sidebar_glass;
    kGlassDrawer = d.drawer_glass;
    kGlassCard = d.card_glass;
    kGlassEditor = d.editor_glass;
    kGlassControl = d.control_glass;
    kGlassPopup = d.popup_glass;
    kRowLine = d.row_line;
    kPanelHeadBg = with_alpha(d.bg_control, 0.72f);
    kAccentLight = d.accent_light;
    kSliderTrack = d.slider_track;
    kToggleTrackOn = d.accent_track;
    kSecHead = mix_color(d.secondary, d.muted, 0.55f);
    kTextDim = mix_color(d.muted, d.main, 0.42f);
}

// Id-keyed eased scalar backing every hover / toggle animation so the UI
// glides between states instead of snapping.
float smooth_value(const char* id, float target, float speed)
{
    static std::unordered_map<std::string, float> values;
    const std::string key(id);
    auto it = values.find(key);
    float current = it == values.end() ? target : it->second;
    current += (target - current) * ImMin(1.0f, ImGui::GetIO().DeltaTime * speed);
    values[key] = current;
    return current;
}

// Same easing keyed by an ImGuiID, so widgets inside PushID scopes animate independently.
float smooth_value_key(ImGuiID id, float target, float speed)
{
    static std::unordered_map<ImGuiID, float> values;
    auto it = values.find(id);
    float current = it == values.end() ? target : it->second;
    current += (target - current) * ImMin(1.0f, ImGui::GetIO().DeltaTime * speed);
    values[id] = current;
    return current;
}

// Rounded vertical gradient: ImGui 1.88's AddRectFilledMultiColor cannot round
// corners, so caps are drawn rounded and the body is filled with thin strips.
void gradient_round_rect(ImDrawList* dl, ImVec2 a, ImVec2 b, ImU32 top, ImU32 bottom, float rounding)
{
    const float h = b.y - a.y;
    const float r = ImMin(rounding, h * 0.5f);
    if (r <= 0.5f)
    {
        dl->AddRectFilledMultiColor(a, b, top, top, bottom, bottom);
        return;
    }
    dl->AddRectFilled(a, ImVec2(b.x, a.y + r), top, r, ImDrawFlags_RoundCornersTop);
    dl->AddRectFilled(ImVec2(a.x, b.y - r), b, bottom, r, ImDrawFlags_RoundCornersBottom);
    constexpr int strips = 40;
    const float y0 = a.y + r;
    const float y1 = b.y - r;
    const float step = (y1 - y0) / static_cast<float>(strips);
    for (int i = 0; i < strips; ++i)
    {
        const float t = (static_cast<float>(i) + 0.5f) / static_cast<float>(strips);
        dl->AddRectFilled(ImVec2(a.x, y0 + step * static_cast<float>(i)),
                          ImVec2(b.x, y0 + step * static_cast<float>(i + 1) + 0.5f), mix_color(top, bottom, t));
    }
}

struct pending_file_open_t
{
    std::string name;
    std::string content;
};

std::mutex& file_open_mutex()
{
    static std::mutex m;
    return m;
}

std::deque<pending_file_open_t>& file_open_queue()
{
    static std::deque<pending_file_open_t> q;
    return q;
}

void launch_open_file_dialog()
{
    std::thread(
        []()
        {
            wchar_t path[MAX_PATH] = {};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.lpstrFilter = L"Lua Scripts (*.lua;*.luau;*.txt)\0*.lua;*.luau;*.txt\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = path;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
            if (!GetOpenFileNameW(&ofn))
                return;

            std::ifstream in(path, std::ios::binary);
            if (!in)
                return;
            std::ostringstream ss;
            ss << in.rdbuf();
            std::filesystem::path p(path);
            std::lock_guard<std::mutex> lk(file_open_mutex());
            file_open_queue().push_back({p.filename().string(), ss.str()});
        })
        .detach();
}

enum class SaveFileKind
{
    Lua = 0,
    Log = 1,
    Html = 2,
};

void launch_save_file_dialog(std::string default_name, std::string content, SaveFileKind kind = SaveFileKind::Lua)
{
    std::thread(
        [name = std::move(default_name), data = std::move(content), kind]()
        {
            wchar_t path[MAX_PATH] = {};
            std::wstring wname(name.begin(), name.end());
            wcsncpy_s(path, wname.c_str(), _TRUNCATE);

            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.lpstrFilter = kind == SaveFileKind::Log    ? L"Log Files (*.log)\0*.log\0All Files (*.*)\0*.*\0"
                              : kind == SaveFileKind::Html ? L"HTML Files (*.html)\0*.html\0All Files (*.*)\0*.*\0"
                                                           : L"Lua Scripts (*.lua)\0*.lua\0All Files (*.*)\0*.*\0";
            ofn.lpstrDefExt = kind == SaveFileKind::Log ? L"log" : (kind == SaveFileKind::Html ? L"html" : L"lua");
            ofn.lpstrFile = path;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
            if (!GetSaveFileNameW(&ofn))
                return;

            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            if (out)
                out.write(data.data(), static_cast<std::streamsize>(data.size()));
        })
        .detach();
}

bool contains_icase(const std::string& haystack, const char* needle)
{
    if (!needle || needle[0] == '\0')
        return true;
    const size_t nlen = std::strlen(needle);
    if (nlen > haystack.size())
        return false;
    for (size_t i = 0; i + nlen <= haystack.size(); ++i)
    {
        bool match = true;
        for (size_t j = 0; j < nlen; ++j)
        {
            if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
                std::tolower(static_cast<unsigned char>(needle[j])))
            {
                match = false;
                break;
            }
        }
        if (match)
            return true;
    }
    return false;
}

void draw_lua_logo(ImDrawList* dl, ImVec2 center, float radius, ImU32 color)
{
    dl->AddCircleFilled(ImVec2(center.x - radius * 0.08f, center.y + radius * 0.08f), radius * 0.78f, color, 20);
    dl->AddCircleFilled(ImVec2(center.x + radius * 0.25f, center.y - radius * 0.24f), radius * 0.23f, kBgBlack, 12);
    dl->AddCircleFilled(ImVec2(center.x + radius * 0.76f, center.y - radius * 0.74f), radius * 0.21f, color, 12);
}

void draw_solar_icon(ImDrawList* dl, int icon, ImVec2 center, float size, ImU32 col)
{
    using namespace module::core::graphics::ui;
    void* atlas = c_ui::icon_atlas;
    if (!atlas || icon < 0 || icon >= ICON_COUNT)
        return;

    const int c = icon % 8;
    const int r = icon / 8;
    const float u0 = static_cast<float>(c * icon_atlas_cell) / static_cast<float>(icon_atlas_width);
    const float v0 = static_cast<float>(r * icon_atlas_cell) / static_cast<float>(icon_atlas_height);
    const float u1 = static_cast<float>((c + 1) * icon_atlas_cell) / static_cast<float>(icon_atlas_width);
    const float v1 = static_cast<float>((r + 1) * icon_atlas_cell) / static_cast<float>(icon_atlas_height);
    const float h = size * 0.5f;
    dl->AddImage(reinterpret_cast<ImTextureID>(atlas), ImVec2(center.x - h, center.y - h),
                 ImVec2(center.x + h, center.y + h), ImVec2(u0, v0), ImVec2(u1, v1), col);
}

void draw_atlas_icon(int icon, ImVec2 center, float size, ImU32 tint)
{
    draw_solar_icon(ImGui::GetWindowDrawList(), icon, center, size, tint);
}

bool atlas_square_btn(const char* id, int icon, float size, bool active, const char* tooltip)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(size, size));
    const bool hovered = ImGui::IsItemHovered();

    if (active)
        dl->AddRectFilled(p, ImVec2(p.x + size, p.y + size), kBgActive, 8.0f);
    else if (hovered)
        dl->AddRectFilled(p, ImVec2(p.x + size, p.y + size), kBgHover, 8.0f);

    if (active)
        dl->AddRect(p, ImVec2(p.x + size, p.y + size), kBorderStrong, 8.0f);

    const ImU32 tint = (active || hovered) ? IM_COL32(250, 252, 255, 255) : IM_COL32(185, 192, 204, 255);
    draw_atlas_icon(icon, ImVec2(p.x + size * 0.5f, p.y + size * 0.5f), size * 0.70f, tint);

    if (hovered && tooltip && tooltip[0] != '\0')
        ImGui::SetTooltip("%s", tooltip);
    return clicked;
}

enum class vec_icon
{
    terminal,
    pulse,
    settings,
    minimize,
    close,
    play,
    trash,
    clipboard,
    folder,
    save,
    plug,
    search,
    browse,
    refresh,
    copy,
    explorer
};

void draw_vec_icon(ImDrawList* dl, vec_icon icon, ImVec2 c, float s, ImU32 col)
{
    using namespace module::core::graphics::ui;
    int id = ICON_CLOSE;
    switch (icon)
    {
    case vec_icon::terminal:
        id = ICON_TERMINAL;
        break;
    case vec_icon::pulse:
        id = ICON_PULSE;
        break;
    case vec_icon::settings:
        id = ICON_SETTINGS;
        break;
    case vec_icon::minimize:
        id = ICON_MINIMIZE;
        break;
    case vec_icon::close:
        id = ICON_CLOSE;
        break;
    case vec_icon::play:
        id = ICON_PLAY;
        break;
    case vec_icon::trash:
        id = ICON_DELETE;
        break;
    case vec_icon::clipboard:
        id = ICON_CLIPBOARD;
        break;
    case vec_icon::folder:
        id = ICON_FOLDER;
        break;
    case vec_icon::save:
        id = ICON_SAVE;
        break;
    case vec_icon::plug:
        id = ICON_PLUG;
        break;
    case vec_icon::search:
        id = ICON_SEARCH;
        break;
    case vec_icon::browse:
        id = ICON_GLOBE;
        break;
    case vec_icon::refresh:
        id = ICON_REFRESH;
        break;
    case vec_icon::copy:
        id = ICON_COPY;
        break;
    case vec_icon::explorer:
        id = ICON_TREE;
        break;
    }
    draw_solar_icon(dl, id, c, s, col);
}

bool icon_square_btn(const char* id, vec_icon icon, float size, bool active, const char* tooltip, bool outlined = true,
                     ImU32 forced_tint = 0)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(size, size));
    const bool hovered = ImGui::IsItemHovered();

    if (active)
        dl->AddRectFilled(p, ImVec2(p.x + size, p.y + size), kBgActive, 8.0f);
    else if (hovered)
        dl->AddRectFilled(p, ImVec2(p.x + size, p.y + size), kBgHover, 8.0f);
    else if (outlined)
        dl->AddRectFilled(p, ImVec2(p.x + size, p.y + size), kBgSurface, 8.0f);

    if (active || outlined)
        dl->AddRect(p, ImVec2(p.x + size, p.y + size), (active || hovered) ? kBorderStrong : kBorder, 8.0f);

    ImU32 tint = forced_tint ? forced_tint : ((active || hovered) ? kTextPrimary : kTextSecondary);
    draw_vec_icon(dl, icon, ImVec2(p.x + size * 0.5f, p.y + size * 0.5f), size * 0.52f, tint);

    if (hovered && tooltip && tooltip[0] != '\0')
        ImGui::SetTooltip("%s", tooltip);
    return clicked;
}

bool execute_primary_btn(const char* id, float height, float scale)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const char* label = "Execute";
    const ImVec2 text_sz = ImGui::CalcTextSize(label);
    const float icon_sz = 12.0f * scale;
    const float pad_x = 11.0f * scale;
    const float gap = 6.0f * scale;
    const float width = pad_x + icon_sz + gap + text_sz.x + pad_x;

    ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(width, height));
    const bool hovered = ImGui::IsItemHovered();

    gradient_round_rect(dl, p, ImVec2(p.x + width, p.y + height), hovered ? kExecHoverTop : kExecTop,
                        hovered ? kExecHoverBottom : kExecBottom, 8.0f);
    dl->AddRect(p, ImVec2(p.x + width, p.y + height), kAccentBorder, 8.0f);

    draw_vec_icon(dl, vec_icon::play, ImVec2(p.x + pad_x + icon_sz * 0.5f, p.y + height * 0.5f), icon_sz, kOnAccent);
    dl->AddText(ImVec2(p.x + pad_x + icon_sz + gap, p.y + (height - text_sz.y) * 0.5f), kOnAccent, label);
    return clicked;
}

struct explorer_entry_t
{
    std::string name;
    std::string source;
    std::filesystem::path disk_path;
    bool from_scripts = false;
};

std::vector<explorer_entry_t> collect_explorer_scripts()
{
    std::vector<explorer_entry_t> out;
    auto scan_folder = [&](const std::filesystem::path& folder, bool from_scripts)
    {
        if (folder.empty())
            return;
        std::error_code ec;
        if (!std::filesystem::exists(folder, ec) || ec)
            return;
        std::vector<explorer_entry_t> local;
        for (const auto& entry : std::filesystem::directory_iterator(folder, ec))
        {
            if (ec)
                break;
            std::error_code entry_ec;
            if (!entry.is_regular_file(entry_ec) || entry_ec)
                continue;
            std::string ext = entry.path().extension().string();
            std::transform(ext.begin(), ext.end(), ext.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (ext != ".lua" && ext != ".luau" && !(from_scripts && ext == ".txt"))
                continue;
            local.push_back({entry.path().filename().string(), {}, entry.path(), from_scripts});
        }
        std::sort(local.begin(), local.end(),
                  [](const explorer_entry_t& a, const explorer_entry_t& b) { return a.name < b.name; });
        out.insert(out.end(), local.begin(), local.end());
    };
    scan_folder(Shared::workspace_folder, false);
    scan_folder(Shared::scripts_folder, true);
    return out;
}

// ── Script browser (ScriptBlox) ─────────────────────────────────────────────
// Provider queries run on detached worker threads; results are published into
// a mutex-guarded snapshot that the render thread copies once per frame.
struct browser_script_t
{
    std::string title;
    std::string game;
    std::string author;
    std::string slug;
    std::string source;
    std::string image_url;
    int views = 0;
    int likes = 0;
    int executes = 0;
    std::string description;
    std::string created_at;
    std::string provider;
    std::string source_url;
    bool verified = false;
    bool key = false;
    bool keyless = false;
    bool patched = false;
};

struct browser_state_t
{
    std::mutex mutex;
    std::vector<browser_script_t> items;
    bool loading = false;
    std::string error;
    unsigned long long generation = 0;
    std::string query;
    int next_page = 1;
    int total_pages = 1;
    std::unordered_map<std::string, bool> seen;
};

browser_state_t& browser_state()
{
    static browser_state_t state;
    return state;
}

std::string browser_url_encode(const std::string& value)
{
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size() * 3);
    for (const unsigned char c : value)
    {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~')
            out.push_back(static_cast<char>(c));
        else
        {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0F]);
        }
    }
    return out;
}

bool browser_http_get(const std::string& url, std::string& body, std::string& error)
{
    const cpr::Response response = cpr::Get(
        cpr::Url{url},
        cpr::Header{{"User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                                   "Chrome/131.0.0.0 Safari/537.36"},
                    {"Accept", "application/json,text/html;q=0.9,*/*;q=0.8"},
                    {"Accept-Language", "en-US,en;q=0.9"}},
        cpr::Timeout{20000});
    if (response.status_code != 200)
    {
        error = "HTTP " + std::to_string(response.status_code);
        return false;
    }
    body = response.text;
    return true;
}

struct browser_thumb_t
{
    void* srv = nullptr;
    int width = 0;
    int height = 0;
    int state = 0; // 1 = loading, 2 = ready, 3 = failed
};

std::mutex& browser_thumb_mutex()
{
    static std::mutex mutex;
    return mutex;
}

std::unordered_map<std::string, browser_thumb_t>& browser_thumbs()
{
    static std::unordered_map<std::string, browser_thumb_t> cache;
    return cache;
}

bool browser_thumb_ready(const std::string& url, void*& srv, int& w, int& h)
{
    w = h = 0;
    if (url.empty())
        return false;
    std::lock_guard<std::mutex> lock(browser_thumb_mutex());
    const auto it = browser_thumbs().find(url);
    if (it == browser_thumbs().end() || it->second.state != 2 || !it->second.srv)
        return false;
    srv = it->second.srv;
    w = it->second.width;
    h = it->second.height;
    return true;
}

bool browser_thumb_ready(const std::string& url, void*& srv)
{
    int w = 0, h = 0;
    return browser_thumb_ready(url, srv, w, h);
}

void browser_fetch_thumbnails(std::vector<std::string> urls)
{
    // One blocking HTTP round-trip per image serially made a page of banners
    // trickle in over tens of seconds; run a small worker pool instead. This
    // function already runs on a detached thread, so joining workers is fine.
    auto fetch_one = [](const std::string& url)
    {
        {
            std::lock_guard<std::mutex> lock(browser_thumb_mutex());
            if (browser_thumbs().size() >= 120)
                return;
            const auto inserted = browser_thumbs().emplace(url, browser_thumb_t{});
            if (!inserted.second)
                return;
            inserted.first->second.state = 1;
        }

        std::string body;
        std::string error;
        void* srv = nullptr;
        int width = 0;
        int height = 0;
        if (browser_http_get(url, body, error) && !body.empty() && Drawing::g_UploadImageFn)
            srv = Drawing::g_UploadImageFn(body.data(), body.size(), &width, &height);

        std::lock_guard<std::mutex> lock(browser_thumb_mutex());
        const auto it = browser_thumbs().find(url);
        if (it == browser_thumbs().end())
        {
            if (srv && Drawing::g_ReleaseImageFn)
                Drawing::g_ReleaseImageFn(srv);
            return;
        }
        it->second.srv = srv;
        it->second.width = width;
        it->second.height = height;
        it->second.state = srv ? 2 : 3;
    };

    const size_t workers = ImMin<size_t>(urls.size(), 6);
    if (workers <= 1)
    {
        for (const std::string& url : urls)
            fetch_one(url);
        return;
    }
    std::vector<std::thread> pool;
    pool.reserve(workers);
    for (size_t w = 0; w < workers; ++w)
        pool.emplace_back(
            [&urls, &fetch_one, w, workers]()
            {
                for (size_t i = w; i < urls.size(); i += workers)
                    fetch_one(urls[i]);
            });
    for (auto& t : pool)
        t.join();
}

std::string browser_json_string(const nlohmann::json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string())
        return {};
    return it->get<std::string>();
}

int browser_json_int(const nlohmann::json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_number())
        return 0;
    return it->get<int>();
}

bool browser_json_bool(const nlohmann::json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_boolean())
        return false;
    return it->get<bool>();
}

std::string browser_count_label(int value)
{
    char buffer[32];
    if (value >= 1000000)
        snprintf(buffer, sizeof(buffer), "%.1fM", static_cast<double>(value) / 1000000.0);
    else if (value >= 1000)
        snprintf(buffer, sizeof(buffer), "%.1fK", static_cast<double>(value) / 1000.0);
    else
        snprintf(buffer, sizeof(buffer), "%d", value);
    return buffer;
}

std::string browser_tab_name(const std::string& title)
{
    std::string name;
    name.reserve(title.size());
    for (const char c : title)
    {
        if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' ||
            c == '\n' || c == '\r' || c == '\t')
            name.push_back('_');
        else
            name.push_back(c);
        if (name.size() >= 48)
            break;
    }
    while (!name.empty() && name.back() == ' ')
        name.pop_back();
    if (name.empty())
        name = "script";
    return name + ".lua";
}

std::string browser_time_ago(const std::string& iso)
{
    if (iso.size() < 19)
        return {};
    int year = 0, mon = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (sscanf(iso.c_str(), "%d-%d-%dT%d:%d:%d", &year, &mon, &day, &hour, &minute, &second) != 6)
        return {};
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = mon - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    const long long then = static_cast<long long>(_mkgmtime(&tm));
    if (then <= 0)
        return {};
    const long long now = static_cast<long long>(std::time(nullptr));
    long long delta = now - then;
    if (delta < 0)
        delta = 0;
    if (delta < 60)
        return std::to_string(delta) + " seconds ago";
    if (delta < 3600)
        return std::to_string(delta / 60) + " minutes ago";
    if (delta < 86400)
        return std::to_string(delta / 3600) + " hours ago";
    if (delta < 86400 * 30)
        return std::to_string(delta / 86400) + " days ago";
    if (delta < 86400LL * 365)
        return std::to_string(delta / (86400 * 30)) + " months ago";
    return std::to_string(delta / (86400 * 365)) + " years ago";
}

std::vector<browser_script_t> browser_parse_scriptblox(const std::string& body, std::string& error, int& total_pages)
{
    total_pages = 1;
    const nlohmann::json root = nlohmann::json::parse(body, nullptr, false);
    if (root.is_discarded())
    {
        error = "Invalid ScriptBlox response";
        return {};
    }

    const auto result = root.find("result");
    if (result == root.end() || !result->is_object())
    {
        error = "ScriptBlox returned no results";
        return {};
    }
    const auto scripts = result->find("scripts");
    if (scripts == result->end() || !scripts->is_array())
    {
        error = "ScriptBlox returned no results";
        return {};
    }

    const auto total = result->find("totalPages");
    if (total != result->end() && total->is_number())
        total_pages = (std::max)(1, total->get<int>());

    std::vector<browser_script_t> out;
    out.reserve(scripts->size());
    for (const auto& item : *scripts)
    {
        if (!item.is_object())
            continue;
        browser_script_t script;
        script.provider = "ScriptBlox";
        script.title = browser_json_string(item, "title");
        if (script.title.empty())
            script.title = "Untitled";
        script.slug = browser_json_string(item, "slug");
        const auto game = item.find("game");
        if (game != item.end() && game->is_object())
            script.game = browser_json_string(*game, "name");
        script.views = browser_json_int(item, "views");
        script.likes = browser_json_int(item, "likeCount");
        script.executes = browser_json_int(item, "executes");
        script.description = browser_json_string(item, "description");
        script.created_at = browser_json_string(item, "createdAt");
        script.executes = browser_json_int(item, "executes");
        script.description = browser_json_string(item, "description");
        script.created_at = browser_json_string(item, "createdAt");
        script.verified = browser_json_bool(item, "verified");
        script.key = browser_json_bool(item, "key");
        script.patched = browser_json_bool(item, "isPatched");
        script.keyless = browser_json_bool(item, "keyless") || !script.key;
        script.source = browser_json_string(item, "script");

        std::string image = browser_json_string(item, "image");
        if (image.empty() && game != item.end() && game->is_object())
            image = browser_json_string(*game, "imageUrl");
        if (!image.empty())
        {
            if (image.rfind("http", 0) == 0)
                script.image_url = image;
            else if (image[0] == '/')
                script.image_url = "https://scriptblox.com" + image;
            else
                script.image_url = "https://scriptblox.com/" + image;
        }

        const auto credits = item.find("credits");
        if (credits != item.end() && credits->is_array() && !credits->empty() && (*credits)[0].is_string())
            script.author = (*credits)[0].get<std::string>();
        if (script.source.empty() && !script.slug.empty())
            script.source = "loadstring(game:HttpGet(\"https://scriptblox.com/raw/" + script.slug + "\"))()";
        out.push_back(std::move(script));
    }
    return out;
}

std::vector<browser_script_t> browser_parse_rscripts(const std::string& body, std::string& error, int& total_pages)
{
    total_pages = 1;
    const nlohmann::json root = nlohmann::json::parse(body, nullptr, false);
    if (root.is_discarded() || !root.is_object())
    {
        error = "Invalid RScripts response";
        return {};
    }
    const auto info = root.find("info");
    if (info != root.end() && info->is_object())
        total_pages = (std::max)(1, browser_json_int(*info, "totalPages"));
    const auto scripts = root.find("scripts");
    if (scripts == root.end() || !scripts->is_array())
    {
        error = "RScripts returned no results";
        return {};
    }
    std::vector<browser_script_t> out;
    for (const auto& item : *scripts)
    {
        if (!item.is_object())
            continue;
        browser_script_t script;
        script.provider = "RScripts";
        script.title = browser_json_string(item, "title");
        if (script.title.empty())
            script.title = "Untitled";
        script.slug = browser_json_string(item, "slug");
        script.description = browser_json_string(item, "description");
        script.created_at = browser_json_string(item, "createdAt");
        script.views = browser_json_int(item, "views");
        script.likes = browser_json_int(item, "likes");
        script.key = browser_json_bool(item, "keySystem");
        script.keyless = !script.key;
        const auto game = item.find("game");
        if (game != item.end() && game->is_object())
        {
            script.game = browser_json_string(*game, "title");
            std::string gameImg = browser_json_string(*game, "imgurl");
            if (script.image_url.empty() && !gameImg.empty())
                script.image_url = gameImg;
        }
        const auto user = item.find("user");
        if (user != item.end() && user->is_object())
        {
            script.author = browser_json_string(*user, "username");
            script.verified = browser_json_bool(*user, "verified");
        }
        script.image_url = browser_json_string(item, "image");
        if (script.image_url.empty() && game != item.end() && game->is_object())
            script.image_url = browser_json_string(*game, "imgurl");
        script.source_url = browser_json_string(item, "rawScript");
        if (script.source_url.find("http") != 0)
            script.source_url.clear();
        if (!script.source_url.empty())
            script.source = "loadstring(game:HttpGet(\"" + script.source_url + "\"))()";
        out.push_back(std::move(script));
    }
    return out;
}

std::vector<browser_script_t> browser_parse_haxhell(const std::string& body, std::string& error, int& total_pages)
{
    total_pages = 1;
    const nlohmann::json root = nlohmann::json::parse(body, nullptr, false);
    if (root.is_discarded() || !root.is_object())
    {
        error = "Invalid HaxHell response";
        return {};
    }
    const auto pagination = root.find("pagination");
    if (pagination != root.end() && pagination->is_object())
        total_pages = (std::max)(1, browser_json_int(*pagination, "totalPages"));
    const auto data = root.find("data");
    if (data == root.end() || !data->is_array())
    {
        error = "HaxHell returned no results";
        return {};
    }
    std::vector<browser_script_t> out;
    for (const auto& item : *data)
    {
        if (!item.is_object())
            continue;
        browser_script_t script;
        script.provider = "HaxHell";
        script.title = browser_json_string(item, "title");
        if (script.title.empty())
            script.title = "Untitled";
        script.slug = browser_json_string(item, "slug");
        script.description = browser_json_string(item, "description");
        script.created_at = browser_json_string(item, "createdAt");
        const auto game = item.find("game");
        if (game != item.end() && game->is_object())
            script.game = browser_json_string(*game, "name");
        const auto author = item.find("author");
        if (author != item.end() && author->is_object())
            script.author = browser_json_string(*author, "username");
        const auto stats = item.find("stats");
        if (stats != item.end() && stats->is_object())
        {
            script.views = browser_json_int(*stats, "views");
            script.likes = browser_json_int(*stats, "likes");
        }
        const auto flags = item.find("flags");
        if (flags != item.end() && flags->is_object())
        {
            script.key = browser_json_bool(*flags, "keySystem");
            script.verified = browser_json_bool(*flags, "verified");
            script.patched = browser_json_bool(*flags, "patched");
        }
        script.keyless = !script.key;
        const auto media = item.find("media");
        if (media != item.end() && media->is_object())
            script.image_url = browser_json_string(*media, "thumbnailUrl");
        if (!script.slug.empty())
        {
            script.source_url = "https://haxhell.com/api/raw/" + script.slug;
            script.source = "loadstring(game:HttpGet(\"" + script.source_url + "\"))()";
        }
        out.push_back(std::move(script));
    }
    return out;
}

std::vector<browser_script_t> browser_fetch(const std::string& query, int page, std::string& error, int& total_pages)
{
    total_pages = 1;
    std::vector<browser_script_t> merged;
    std::string lastError;

    auto append = [&](std::vector<browser_script_t> part, int pages)
    {
        total_pages = (std::max)(total_pages, pages);
        for (auto& item : part)
            merged.push_back(std::move(item));
    };

    {
        std::string body;
        std::string err;
        std::string url;
        if (query.empty())
            url = "https://scriptblox.com/api/script/fetch?page=" + std::to_string(page);
        else
            url = "https://scriptblox.com/api/script/search?q=" + browser_url_encode(query) +
                  "&page=" + std::to_string(page) + "&mode=free";
        int pages = 1;
        if (browser_http_get(url, body, err))
            append(browser_parse_scriptblox(body, err, pages), pages);
        else
            lastError = err;
    }
    {
        std::string body;
        std::string err;
        std::string url =
            "https://rscripts.net/api/v2/scripts?page=" + std::to_string(page) + "&orderBy=date&sort=desc";
        if (!query.empty())
            url += "&search=" + browser_url_encode(query);
        int pages = 1;
        if (browser_http_get(url, body, err))
            append(browser_parse_rscripts(body, err, pages), pages);
        else if (lastError.empty())
            lastError = err;
    }
    {
        std::string body;
        std::string err;
        std::string url = "https://haxhell.com/api/v1/scripts?page=" + std::to_string(page);
        if (!query.empty())
            url += "&search=" + browser_url_encode(query);
        int pages = 1;
        if (browser_http_get(url, body, err))
            append(browser_parse_haxhell(body, err, pages), pages);
        else if (lastError.empty())
            lastError = err;
    }
    if (merged.empty() && !lastError.empty())
        error = lastError;
    return merged;
}

bool browser_fetch_source_text(const browser_script_t& item, std::string& out)
{
    if (!item.source_url.empty())
    {
        std::string body;
        std::string err;
        if (browser_http_get(item.source_url, body, err))
        {
            out = std::move(body);
            return true;
        }
    }
    if (!item.source.empty())
    {
        out = item.source;
        return true;
    }
    return false;
}

void browser_start_search(std::string query)
{
    browser_state_t& state = browser_state();
    unsigned long long generation = 0;
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        generation = ++state.generation;
        state.loading = true;
        state.error.clear();
        state.items.clear();
        state.seen.clear();
        state.query = query;
        state.next_page = 1;
        state.total_pages = 1;
    }

    std::thread(
        [query = std::move(query), generation]()
        {
            std::string error;
            int total_pages = 1;
            std::vector<browser_script_t> items = browser_fetch(query, 1, error, total_pages);

            std::vector<std::string> images;
            images.reserve(items.size());
            for (const auto& item : items)
                if (!item.image_url.empty())
                    images.push_back(item.image_url);

            browser_state_t& state = browser_state();
            {
                std::lock_guard<std::mutex> lock(state.mutex);
                if (generation != state.generation)
                    return;
                state.items = std::move(items);
                for (const auto& item : state.items)
                    if (!item.slug.empty())
                        state.seen[item.slug] = true;
                state.error = std::move(error);
                state.loading = false;
                state.next_page = 2;
                state.total_pages = total_pages;
            }

            if (!images.empty())
                std::thread([images = std::move(images)]() { browser_fetch_thumbnails(std::move(images)); }).detach();
        })
        .detach();
}

void browser_start_load_more()
{
    browser_state_t& state = browser_state();
    std::string query;
    unsigned long long generation = 0;
    int page = 1;
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        if (state.loading || state.next_page > state.total_pages)
            return;
        state.loading = true;
        query = state.query;
        generation = state.generation;
        page = state.next_page;
    }

    std::thread(
        [query = std::move(query), generation, page]()
        {
            std::string error;
            int total_pages = 1;
            std::vector<browser_script_t> fetched = browser_fetch(query, page, error, total_pages);

            std::vector<std::string> images;
            browser_state_t& state = browser_state();
            {
                std::lock_guard<std::mutex> lock(state.mutex);
                if (generation != state.generation)
                    return;
                for (auto& item : fetched)
                {
                    if (!item.slug.empty() && state.seen.find(item.slug) != state.seen.end())
                        continue;
                    if (!item.slug.empty())
                        state.seen[item.slug] = true;
                    if (!item.image_url.empty())
                        images.push_back(item.image_url);
                    state.items.push_back(std::move(item));
                }
                state.next_page = page + 1;
                state.total_pages = total_pages;
                if (state.items.empty() && !error.empty())
                    state.error = std::move(error);
                state.loading = false;
            }

            if (!images.empty())
                std::thread([images = std::move(images)]() { browser_fetch_thumbnails(std::move(images)); }).detach();
        })
        .detach();
}

float browser_badge(ImDrawList* dl, ImVec2 pos, const char* text, ImU32 fg, ImU32 bg, float scale)
{
    const ImVec2 size = ImGui::CalcTextSize(text);
    const float h = 17.0f * scale;
    const float w = size.x + 12.0f * scale;
    dl->AddRectFilled(pos, ImVec2(pos.x + w, pos.y + h), bg, 6.0f);
    dl->AddText(ImVec2(pos.x + 6.0f * scale, pos.y + (h - size.y) * 0.5f), fg, text);
    return w + 5.0f * scale;
}

bool browser_button(const char* id, const char* label, float w, float h, bool primary, bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    const bool hovered = ImGui::IsItemHovered() && enabled;
    const bool held = ImGui::IsItemActive() && enabled;
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 22.0f);
    const float scale = ui_dpi_scale_value();
    const float round = ImMin(9.0f * scale, h * 0.5f);

    if (primary && enabled)
    {
        const ImU32 bg = held ? kAccentPressed : mix_color(kAccent, kAccentHover, t);
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), bg, round);
    }
    else
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), enabled ? mix_color(kInputBg, kRaisedBg, t) : kInputBg, round);
    }

    const ImVec2 text = ImGui::CalcTextSize(label);
    const ImU32 fg = !enabled ? kTextMuted : primary ? kOnAccent : mix_color(kTextPrimary, kTextPrimary, t);
    dl->AddText(ImVec2(p.x + (w - text.x) * 0.5f, p.y + (h - text.y) * 0.5f), fg, label);
    return clicked && enabled;
}

// ── BlazeUI widget kit — 1:1 with mockups/blaze-redesign/styles.css ─────────
int g_blaze_popup_frame = -1;

ImFont* blaze_reg_font()
{
    auto& f = ImGui::GetIO().Fonts->Fonts;
    return f.Size > 3 ? f[3] : ImGui::GetFont();
}
ImFont* blaze_bold_font()
{
    auto& f = ImGui::GetIO().Fonts->Fonts;
    return f.Size > 2 ? f[2] : ImGui::GetFont();
}
ImFont* blaze_brand_font()
{
    auto& f = ImGui::GetIO().Fonts->Fonts;
    return f.Size > 4 ? f[4] : ImGui::GetFont();
}
ImFont* blaze_mono_font()
{
    auto& f = ImGui::GetIO().Fonts->Fonts;
    return f.Size > 1 ? f[1] : ImGui::GetFont();
}

float blaze_text_tracked(ImDrawList* dl, ImFont* font, float size, ImVec2 pos, ImU32 col, const char* text,
                         float tracking)
{
    float x = pos.x;
    for (const char* p = text; *p; ++p)
    {
        char ch[2] = {*p, 0};
        dl->AddText(font, size, ImVec2(x, pos.y), col, ch);
        x += font->CalcTextSizeA(size, FLT_MAX, 0.0f, ch).x + tracking;
    }
    return x - pos.x;
}

// .icon-btn — 36x36 (small 30x30) rounded 10/8, bg-control, 17px Solar icon.
bool blaze_icon_btn(const char* id, int icon, float scale, bool active = false, const char* tooltip = nullptr,
                    bool compact = false, bool outlined = false)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float size = (compact ? 30.0f : 36.0f) * scale;
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(size, size));
    const bool hovered = ImGui::IsItemHovered();
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 22.0f);
    const float round = (compact ? 8.0f : 10.0f) * scale;
    const ImVec2 a = p;
    const ImVec2 b = ImVec2(p.x + size, p.y + size);
    if (active)
    {
        dl->AddRectFilled(a, b, kAccentSoft, round);
        dl->AddRect(a, b, kAccent, round, 0, 1.0f);
    }
    else
    {
        dl->AddRectFilled(a, b, mix_color(kInputBg, kRaisedBg, t), round);
        if (outlined)
            dl->AddRect(a, b, kBorder, round, 0, 1.0f);
    }
    const ImU32 fg = active ? kAccentLight : mix_color(kTextMuted, kTextPrimary, t);
    draw_solar_icon(dl, icon, ImVec2(p.x + size * 0.5f, p.y + size * 0.5f), (compact ? 15.0f : 17.0f) * scale, fg);
    if (hovered && tooltip && tooltip[0])
        ImGui::SetTooltip("%s", tooltip);
    return clicked;
}

enum class blaze_btn_kind
{
    normal,
    primary,
    ghost,
    danger
};

float blaze_btn_width(const char* label, float scale, int icon = -1)
{
    return 28.0f * scale + ImGui::CalcTextSize(label).x + (icon >= 0 ? 23.0f * scale : 0.0f);
}

// .btn — 34h (pass height), radius 9, pad 14, gap 8, icon 15.
bool blaze_btn(const char* id, const char* label, float height, float scale,
               blaze_btn_kind kind = blaze_btn_kind::normal, int icon = -1, bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float pad = 14.0f * scale;
    const float icon_sz = 15.0f * scale;
    const float gap = 8.0f * scale;
    const ImVec2 ts = ImGui::CalcTextSize(label);
    const float w = pad * 2.0f + ts.x + (icon >= 0 ? icon_sz + gap : 0.0f);
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, height));
    const bool hovered = ImGui::IsItemHovered() && enabled;
    const bool held = ImGui::IsItemActive() && enabled;
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 22.0f);
    const float round = 9.0f * scale;
    ImU32 fg = kTextPrimary;
    if (kind == blaze_btn_kind::primary)
    {
        const ImU32 bg = !enabled ? kInputBg : (held ? kAccentPressed : mix_color(kAccent, kAccentHover, t));
        fg = enabled ? kOnAccent : kTextMuted;
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + height), bg, round);
    }
    else if (kind == blaze_btn_kind::danger)
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + height), mix_color(kBlazeDangerBg, kBlazeDangerBgHover, t), round);
        fg = kBlazeDanger;
    }
    else if (kind == blaze_btn_kind::ghost)
    {
        if (t > 0.01f)
            dl->AddRectFilled(p, ImVec2(p.x + w, p.y + height), with_alpha(kInputBg, t), round);
        fg = mix_color(kTextMuted, kTextPrimary, t);
    }
    else
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + height), enabled ? mix_color(kInputBg, kRaisedBg, t) : kInputBg,
                          round);
        fg = enabled ? kTextPrimary : kTextMuted;
    }
    float tx = p.x + pad;
    if (icon >= 0)
    {
        draw_solar_icon(dl, icon, ImVec2(tx + icon_sz * 0.5f, p.y + height * 0.5f), icon_sz, fg);
        tx += icon_sz + gap;
    }
    dl->AddText(ImVec2(tx, p.y + (height - ts.y) * 0.5f), fg, label);
    return clicked && enabled;
}

// .dd-pill — 26h radius 7, pad 10/9, 12px label + 12px chevron.
float blaze_pill_width(const char* label, float scale)
{
    return ImGui::CalcTextSize(label).x + 38.0f * scale;
}

bool blaze_dd_pill(const char* id, const char* label, float scale, bool open = false, float height = 26.0f,
                   bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 ts = ImGui::CalcTextSize(label);
    const float w = blaze_pill_width(label, scale);
    const float h = height * scale;
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    const bool hovered = ImGui::IsItemHovered() && enabled;
    const float t = smooth_value(id, (hovered || open) ? 1.0f : 0.0f, 22.0f);
    const float round = 7.0f * scale;
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), mix_color(kInputBg, kRaisedBg, t), round);
    const ImU32 fg = enabled ? mix_color(kTextSecondary, kTextPrimary, t) : kTextMuted;
    dl->AddText(ImVec2(p.x + 10.0f * scale, p.y + (h - ts.y) * 0.5f), fg, label);
    draw_solar_icon(dl, ICON_CHEV_DOWN, ImVec2(p.x + w - 9.0f * scale - 6.0f * scale, p.y + h * 0.5f), 12.0f * scale,
                    open ? kAccentLight : kTextMuted);
    return clicked && enabled;
}

// Dropdown pill + BlazeUI popup menu with left checkmarks. Returns true when selection changed.
bool blaze_dropdown(const char* id, const char* current, const char* const* items, int count, int* selected,
                    float scale, float height = 26.0f, bool enabled = true)
{
    bool changed = false;
    ImGui::PushID(id);
    const ImVec2 pill_pos = ImGui::GetCursorScreenPos();
    const bool clicked = blaze_dd_pill("##pill", current, scale, ImGui::IsPopupOpen("##popup"), height, enabled);
    if (clicked)
        ImGui::OpenPopup("##popup");
    if (ImGui::BeginPopup("##popup"))
    {
        g_blaze_popup_frame = ImGui::GetFrameCount();
        float max_w = 0.0f;
        ImFont* f = blaze_reg_font();
        const float ts = 13.5f * scale;
        for (int i = 0; i < count; ++i)
            max_w = ImMax(max_w, f->CalcTextSizeA(ts, FLT_MAX, 0.0f, items[i]).x);
        const float pad = 5.0f * scale;
        const float row_h = 31.0f * scale;
        const float row_w = ImMax(156.0f * scale, max_w + (10.0f + 13.0f + 9.0f + 10.0f) * scale) - pad * 2.0f;
        const float popup_w = row_w + pad * 2.0f;
        const float popup_h = count * row_h + pad * 2.0f;
        ImDrawList* pdl = ImGui::GetWindowDrawList();
        for (int i = 0; i < count; ++i)
        {
            char rid[24];
            snprintf(rid, sizeof(rid), "##ddi_%d", i);
            const ImVec2 rp = ImGui::GetCursorScreenPos();
            const bool row_clicked = ImGui::InvisibleButton(rid, ImVec2(row_w, row_h));
            const bool hov = ImGui::IsItemHovered();
            const bool sel = *selected == i;
            if (sel)
                pdl->AddRectFilled(rp, ImVec2(rp.x + row_w, rp.y + row_h), kBgActive, 7.0f * scale);
            else if (hov)
                pdl->AddRectFilled(rp, ImVec2(rp.x + row_w, rp.y + row_h), IM_COL32(0x28, 0x2A, 0x35, 255),
                                   7.0f * scale);
            if (sel)
                draw_solar_icon(pdl, ICON_CHECK, ImVec2(rp.x + 10.0f * scale + 6.5f * scale, rp.y + row_h * 0.5f),
                                13.0f * scale, kTextPrimary);
            const float th = f->CalcTextSizeA(ts, FLT_MAX, 0.0f, items[i]).y;
            pdl->AddText(f, ts, ImVec2(rp.x + (10.0f + 13.0f + 9.0f) * scale, rp.y + (row_h - th) * 0.5f),
                         sel ? kTextPrimary : kTextSecondary, items[i]);
            if (row_clicked)
            {
                *selected = i;
                changed = true;
                ImGui::CloseCurrentPopup();
            }
        }
        ImGui::EndPopup();
        (void)pill_pos;
        (void)popup_w;
        (void)popup_h;
    }
    ImGui::PopID();
    return changed;
}

// .toggle — 32x18 track radius 9, 14px knob at 2px inset.
bool blaze_toggle(const char* id, bool* value, float scale)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float w = 32.0f * scale;
    const float h = 18.0f * scale;
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    if (clicked)
        *value = !*value;
    const float t = smooth_value_key(ImGui::GetID(id), *value ? 1.0f : 0.0f, 18.0f);
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), mix_color(kToggleOff, kToggleTrackOn, t), h * 0.5f);
    const float kd = 14.0f * scale;
    const float kx = p.x + 2.0f * scale + (w - 4.0f * scale - kd) * t;
    const float ky = p.y + 2.0f * scale;
    dl->AddCircleFilled(ImVec2(kx + kd * 0.5f, ky + kd * 0.5f), kd * 0.5f, mix_color(kToggleKnobOff, kToggleKnobOn, t),
                        20);
    return clicked;
}

// .slider-wrap — value label + 96x16 track (4px rail, accent fill, 13px white knob).
bool blaze_slider(const char* id, float* value, float min_v, float max_v, float scale, const char* suffix = "",
                  int decimals = 0, float step = 0.0f, bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float track_w = 96.0f * scale;
    const float track_h = 16.0f * scale;
    const float val_w = 44.0f * scale;
    const float gap = 10.0f * scale;
    const ImVec2 start = ImGui::GetCursorScreenPos();
    char val_buf[32];
    if (decimals > 0)
        snprintf(val_buf, sizeof(val_buf), "%.*f%s", decimals, *value, suffix);
    else
        snprintf(val_buf, sizeof(val_buf), "%.0f%s", *value, suffix);
    const ImVec2 vts = ImGui::CalcTextSize(val_buf);
    dl->AddText(ImVec2(start.x + val_w - vts.x, start.y + (track_h - vts.y) * 0.5f),
                enabled ? kTextPrimary : kTextMuted, val_buf);
    const ImVec2 track_min(start.x + val_w + gap, start.y);
    const ImVec2 hit_min(track_min.x - 6.0f * scale, start.y - 2.0f * scale);
    ImGui::SetCursorScreenPos(hit_min);
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(track_w + 12.0f * scale, track_h + 4.0f * scale));
    (void)clicked;
    const bool active = enabled && ImGui::IsItemActive();
    const bool hovered = enabled && ImGui::IsItemHovered();
    bool changed = false;
    if (active)
    {
        const float mx = ImGui::GetIO().MousePos.x - (track_min.x + 6.0f * scale);
        const float t = ImClamp(mx / track_w, 0.0f, 1.0f);
        float nv = min_v + (max_v - min_v) * t;
        if (step > 0.0f)
            nv = min_v + std::floor((nv - min_v) / step + 0.5f) * step;
        nv = ImClamp(nv, min_v, max_v);
        if (nv != *value)
        {
            *value = nv;
            changed = true;
        }
    }
    const float t = max_v > min_v ? ImClamp((*value - min_v) / (max_v - min_v), 0.0f, 1.0f) : 0.0f;
    const float rail_y = start.y + track_h * 0.5f;
    const float rail_h = 4.0f * scale;
    dl->AddRectFilled(ImVec2(track_min.x, rail_y - rail_h * 0.5f),
                      ImVec2(track_min.x + track_w, rail_y + rail_h * 0.5f), kSliderTrack, rail_h * 0.5f);
    const float fill_w = track_w * t;
    if (fill_w > 0.5f)
        dl->AddRectFilled(ImVec2(track_min.x, rail_y - rail_h * 0.5f),
                          ImVec2(track_min.x + ImMax(fill_w, rail_h), rail_y + rail_h * 0.5f), kAccent, rail_h * 0.5f);
    const float kx = track_min.x + fill_w;
    const float kd = 13.0f * scale;
    dl->AddCircleFilled(ImVec2(kx, rail_y + 0.6f * scale), kd * 0.5f + 0.8f * scale, IM_COL32(0, 0, 0, 70), 20);
    dl->AddCircleFilled(ImVec2(kx, rail_y), kd * 0.5f, IM_COL32(255, 255, 255, 255), 20);
    if (hovered || active)
        dl->AddCircle(ImVec2(kx, rail_y), kd * 0.5f + 2.5f * scale, with_alpha(kAccent, 0.45f), 20, 1.5f * scale);
    ImGui::SetCursorScreenPos(ImVec2(start.x, start.y + track_h));
    return changed;
}

// .search-box — 310x36 radius 10, bg-input, border-control, 16px magnifier, 13px regular input.
bool blaze_search_box(const char* id, char* buf, size_t buf_sz, const char* hint, float width, float height,
                      float scale, bool* out_submit = nullptr)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float round = 10.0f * scale;
    dl->AddRectFilled(p, ImVec2(p.x + width, p.y + height), kInputBg, round);
    dl->AddRect(p, ImVec2(p.x + width, p.y + height), kBorderStrong, round, 0, 1.0f);
    draw_solar_icon(dl, ICON_SEARCH, ImVec2(p.x + 20.0f * scale, p.y + height * 0.5f), 16.0f * scale, kTextMuted);
    const float text_x = p.x + 38.0f * scale;
    const float text_w = width - 38.0f * scale - 10.0f * scale;
    ImGui::PushID(id);
    ImGui::PushFont(blaze_reg_font());
    const float fh = ImGui::GetFontSize();
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(0.0f, (height - fh) * 0.5f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 0.0f);
    ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_FrameBgHovered, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_FrameBgActive, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(kTextPrimary));
    ImGui::PushStyleColor(ImGuiCol_TextDisabled, ImGui::ColorConvertU32ToFloat4(kTextMuted));
    ImGui::SetCursorScreenPos(ImVec2(text_x, p.y));
    ImGui::SetNextItemWidth(text_w);
    const bool changed = ImGui::InputTextWithHint("##input", hint, buf, buf_sz, ImGuiInputTextFlags_EnterReturnsTrue);
    const bool active = ImGui::IsItemActive();
    const bool hovered = ImGui::IsItemHovered();
    if (out_submit)
        *out_submit = changed;
    ImGui::PopStyleColor(5);
    ImGui::PopStyleVar(2);
    ImGui::PopFont();
    ImGui::PopID();
    if (active || hovered)
        dl->AddRect(p, ImVec2(p.x + width, p.y + height), active ? kAccent : kBorderStrong, round, 0, 1.0f);
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + height));
    return changed;
}

// .mini-badge — 10px semibold, pad 1/6, radius 5.
float blaze_badge(ImDrawList* dl, ImVec2 pos, const char* text, ImU32 fg, ImU32 bg, float scale)
{
    ImFont* font = ImGui::GetFont();
    const float sz = 13.0f * scale;
    const ImVec2 ts = font->CalcTextSizeA(sz, FLT_MAX, 0.0f, text);
    const float h = 19.0f * scale;
    const float w = ts.x + 12.0f * scale;
    dl->AddRectFilled(pos, ImVec2(pos.x + w, pos.y + h), bg, 5.0f * scale);
    dl->AddText(font, sz, ImVec2(pos.x + 6.0f * scale, pos.y + (h - ts.y) * 0.5f), fg, text);
    return w;
}

float blaze_badge_width(const char* text, float scale)
{
    return ImGui::GetFont()->CalcTextSizeA(13.0f * scale, FLT_MAX, 0.0f, text).x + 12.0f * scale;
}

// .panel-card + .panel-head (34h). Call blaze_panel_head after blaze_panel_card.
void blaze_panel_card(ImDrawList* dl, ImVec2 a, ImVec2 b, float scale)
{
    dl->AddRectFilled(a, b, kGlassCard, 12.0f * scale);
    dl->AddRect(a, b, IM_COL32(255, 255, 255, 14), 12.0f * scale, 0, 1.0f);
}

void blaze_panel_head(ImDrawList* dl, ImVec2 a, ImVec2 b, const char* title, float scale, float head_h = 34.0f)
{
    const float h = head_h * scale;
    dl->AddRectFilled(a, ImVec2(b.x, a.y + h), kPanelHeadBg, 12.0f * scale, ImDrawFlags_RoundCornersTop);
    dl->AddLine(ImVec2(a.x + 1.0f, a.y + h - 0.5f), ImVec2(b.x - 1.0f, a.y + h - 0.5f), kRowLine, 1.0f);
    const float tsz = 13.5f * scale;
    blaze_text_tracked(dl, ImGui::GetFont(), tsz, ImVec2(a.x + 12.0f * scale, a.y + (h - tsz) * 0.5f), kTextMuted,
                       title, 1.0f * scale);
}

// ── New monochrome widgets ──────────────────────────────────────────────────

// Pill switch with an eased knob. Off: charcoal track with a grey knob.
// On: accent track with a white knob.
bool draw_toggle(const char* id, bool* value, float scale)
{
    return blaze_toggle(id, value, scale);
}

float accent_btn_width(const char* label, float scale, bool with_icon = false)
{
    return 14.0f * scale * 2.0f + ImGui::CalcTextSize(label).x + (with_icon ? 12.0f * scale + 7.0f * scale : 0.0f);
}

// Primary action button: accent surface with white content.
bool accent_btn(const char* id, const char* label, float height, float scale, bool with_icon = false,
                bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float pad = 14.0f * scale;
    const float icon_sz = 15.0f * scale;
    const float gap = 8.0f * scale;
    const ImVec2 ts = ImGui::CalcTextSize(label);
    const float w = pad * 2.0f + ts.x + (with_icon ? icon_sz + gap : 0.0f);
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, height));
    const bool hovered = ImGui::IsItemHovered() && enabled;
    const bool held = ImGui::IsItemActive() && enabled;
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 22.0f);
    const float round = 9.0f * scale;
    if (enabled)
    {
        const ImU32 bg = held ? kAccentPressed : mix_color(kAccent, kAccentHover, t);
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + height), bg, round);
    }
    else
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + height), kInputBg, round);
    }
    const ImU32 fg = enabled ? kOnAccent : kTextMuted;
    float tx = p.x + pad;
    if (with_icon)
    {
        draw_solar_icon(dl, ICON_PLAY, ImVec2(tx + icon_sz * 0.5f, p.y + height * 0.5f), icon_sz, fg);
        tx += icon_sz + gap;
    }
    dl->AddText(ImVec2(tx, p.y + (height - ts.y) * 0.5f), fg, label);
    return clicked && enabled;
}

float ghost_btn_width(const char* label, float scale)
{
    return 10.0f * scale + 15.0f * scale + 7.0f * scale + ImGui::CalcTextSize(label).x + 10.0f * scale;
}

// Icon + label toolbar button; stays quiet until hovered.
bool ghost_btn(const char* id, vec_icon icon, const char* label, float scale, bool danger = false)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 ts = ImGui::CalcTextSize(label);
    const float pad = 10.0f * scale;
    const float icon_sz = 15.0f * scale;
    const float gap = 7.0f * scale;
    const float w = pad + icon_sz + gap + ts.x + pad;
    const float h = 30.0f * scale;
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    const bool hovered = ImGui::IsItemHovered();
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 20.0f);

    if (t > 0.01f)
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), mix_color(kRaisedBg, kBgHover, t), 8.0f * scale);
        dl->AddRect(p, ImVec2(p.x + w, p.y + h), kBorder, 8.0f * scale);
    }

    const ImU32 base = danger ? kRed : kTextSecondary;
    const ImU32 hot = danger ? IM_COL32(248, 132, 122, 255) : kTextPrimary;
    const ImU32 tint = mix_color(base, hot, t);
    draw_vec_icon(dl, icon, ImVec2(p.x + pad + icon_sz * 0.5f, p.y + h * 0.5f), icon_sz, tint);
    dl->AddText(ImVec2(p.x + pad + icon_sz + gap, p.y + (h - ts.y) * 0.5f), tint, label);
    return clicked;
}

bool ghost_icon_btn(const char* id, vec_icon icon, float size, float scale, const char* tip)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(size, size));
    const bool hovered = ImGui::IsItemHovered();
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 20.0f);
    if (t > 0.01f)
        dl->AddRectFilled(p, ImVec2(p.x + size, p.y + size), IM_COL32(255, 255, 255, static_cast<int>(10 * t)),
                          8.0f * scale);
    draw_vec_icon(dl, icon, ImVec2(p.x + size * 0.5f, p.y + size * 0.5f), 15.0f * scale,
                  mix_color(kTextSecondary, kTextPrimary, t));
    if (hovered && tip && tip[0])
        ImGui::SetTooltip("%s", tip);
    return clicked;
}

float chip_btn_width(const char* label, float scale)
{
    return ImGui::CalcTextSize(label).x + 24.0f * scale;
}

// Compact labelled action used inside cards and output toolbars.
bool chip_btn(const char* id, const char* label, float scale, bool primary = false, bool danger = false,
              bool enabled = true)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 ts = ImGui::CalcTextSize(label);
    const float w = ts.x + 24.0f * scale;
    const float h = 28.0f * scale;
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, h));
    const bool hovered = ImGui::IsItemHovered() && enabled;
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 20.0f);
    const float round = h * 0.5f;

    if (primary && enabled)
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), kAccentSubtle, round);
        dl->AddRect(p, ImVec2(p.x + w, p.y + h), kAccentBorder, round);
    }
    else if (danger && enabled)
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h),
                          mix_color(IM_COL32(46, 16, 32, 255), IM_COL32(70, 24, 40, 255), t), round);
        dl->AddRect(p, ImVec2(p.x + w, p.y + h), with_alpha(kRed, 0.45f + 0.35f * t), round);
    }
    else
    {
        const ImU32 bg = enabled ? mix_color(kInputBg, kRaisedBg, t) : IM_COL32(14, 14, 14, 255);
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), bg, round);
        dl->AddRect(p, ImVec2(p.x + w, p.y + h), mix_color(kBorder, kAccentBorder, t), round);
    }

    const ImU32 fg = !enabled  ? kTextMuted
                     : primary ? kAccent
                     : danger  ? mix_color(kRed, IM_COL32(255, 160, 160, 255), t)
                               : mix_color(kTextSecondary, kTextPrimary, t);
    dl->AddText(ImVec2(p.x + (w - ts.x) * 0.5f, p.y + (h - ts.y) * 0.5f), fg, label);
    return clicked && enabled;
}

// Subtle square icon button with an outlined surface (refresh, etc.).
bool tile_icon_btn(const char* id, vec_icon icon, float size, float scale, const char* tip)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(size, size));
    const bool hovered = ImGui::IsItemHovered();
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 20.0f);
    if (t > 0.01f)
    {
        dl->AddRectFilled(p, ImVec2(p.x + size, p.y + size), mix_color(kRaisedBg, kBgHover, t), 8.0f * scale);
        dl->AddRect(p, ImVec2(p.x + size, p.y + size), kBorder, 8.0f * scale);
    }
    draw_vec_icon(dl, icon, ImVec2(p.x + size * 0.5f, p.y + size * 0.5f), 15.0f * scale,
                  mix_color(kTextSecondary, kTextPrimary, t));
    if (hovered && tip && tip[0])
        ImGui::SetTooltip("%s", tip);
    return clicked;
}

float nav_btn_width(const char* label, float scale)
{
    return 12.0f * scale * 2.0f + 15.0f * scale + 6.0f * scale + ImGui::CalcTextSize(label).x;
}

bool nav_pill_btn(const char* id, bool atlas, int atlas_icon, vec_icon v_icon, const char* label, float height,
                  float scale, bool active)
{
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float pad = 12.0f * scale;
    const float icon_sz = 15.0f * scale;
    const float gap = 6.0f * scale;
    const ImVec2 ts = ImGui::CalcTextSize(label);
    const float w = pad * 2.0f + icon_sz + gap + ts.x;
    const bool clicked = ImGui::InvisibleButton(id, ImVec2(w, height));
    const bool hovered = ImGui::IsItemHovered();
    const float t = smooth_value(id, hovered && !active ? 1.0f : 0.0f, 18.0f);
    const ImU32 tint = active ? kTextPrimary : mix_color(kTextMuted, kTextSecondary, t);
    const ImU32 icon_col = active ? kTextPrimary : tint;
    const ImVec2 c(p.x + pad + icon_sz * 0.5f, p.y + height * 0.5f);
    if (atlas)
        draw_atlas_icon(atlas_icon, c, icon_sz, icon_col);
    else
        draw_vec_icon(dl, v_icon, c, icon_sz * 0.95f, icon_col);
    dl->AddText(ImVec2(p.x + pad + icon_sz + gap, p.y + (height - ts.y) * 0.5f), tint, label);
    return clicked;
}
struct tree_node_t
{
    int parent = -1;
    int depth = 0;
    std::vector<int> children;
    std::string name;
    std::string class_name;
    std::string path;     // unique internal key (clean path + instance id)
    std::string lua_path; // clean Luau path shown/copied by the UI
    uint64_t instance_id = 0;
    uintptr_t address = 0; // direct-memory scan only; used to materialize Lua refs lazily
    bool truncated = false;
};

struct tree_snapshot_t
{
    std::vector<tree_node_t> nodes;
    bool valid = false;
    bool truncated = false;
    std::string error;
    uint64_t fetched_tick = 0;
    uint64_t build_ms = 0;
    uint64_t generation = 0;
};

std::mutex g_tree_snapshot_mutex;
std::shared_ptr<const tree_snapshot_t> g_tree_snapshot;
std::atomic_bool g_tree_refresh_pending{false};
std::atomic_bool g_tree_force_refresh{false};
std::atomic_bool g_tree_memory_scan_running{false};
std::atomic_bool g_tree_scan_cancel{false};
std::thread g_tree_scan_thread;
// Join the scan worker on module teardown so the walk cannot keep reading
// addresses after the DLL's code is unmapped.
struct tree_scan_join_guard_t
{
    ~tree_scan_join_guard_t()
    {
        g_tree_scan_cancel.store(true, std::memory_order_release);
        if (g_tree_scan_thread.joinable())
            g_tree_scan_thread.join();
    }
};
tree_scan_join_guard_t g_tree_scan_join_guard;
std::atomic<uint64_t> g_explorer_refs_built_generation{0};
std::shared_ptr<tree_snapshot_t> g_tree_build_candidate;
int g_tree_step_ref = LUA_NOREF;
int g_tree_result_ref = LUA_NOREF;
int g_tree_refs_ref = LUA_NOREF;
lua_State* g_tree_step_owner = nullptr;
uint64_t g_tree_build_started_tick = 0;
int g_tree_parse_index = 1;
int g_tree_parse_count = 0;
bool g_tree_result_truncated = false;
uint64_t g_tree_lua_calls = 0;
uint64_t g_tree_lua_ms = 0;
uint64_t g_tree_parse_calls = 0;
uint64_t g_tree_parse_ms = 0;

// Instance references for the current snapshot live in the Lua registry as a
// table keyed by 1-based tree node id. The generation guards against callbacks
// resolving a node id against a newer tree.
char g_explorer_ref_key = 0;
char g_explorer_inst_state_key = 0;
std::atomic<uint64_t> g_explorer_generation{0};

struct prop_entry_t
{
    std::string name;
    std::string text;    // canonical Luau expression, used when editing
    std::string display; // friendly label shown in the pane (Dex-style)
    int kind = 0;        // 0 = readonly, 1 = expression, 2 = string expression, 3 = boolean
    bool bool_value = false;
};

struct props_snapshot_t
{
    uint64_t generation = 0;
    int node_id = -1;
    std::string path;
    bool valid = false;
    std::string error;
    uint64_t fetched_tick = 0;
    uint64_t serial = 0;
    std::vector<prop_entry_t> props;
};

std::mutex g_props_snapshot_mutex;
std::unordered_map<std::string, std::shared_ptr<const props_snapshot_t>> g_props_snapshots;
std::atomic_bool g_props_request_pending{false};
std::atomic<uint64_t> g_props_serial{0};

struct explorer_script_result_t
{
    std::string key;
    std::string tab_name;
    std::string source;
    std::string error;
    uint64_t tick = 0;
    bool cleanup_only = false;
};

struct script_viewer_window_t
{
    std::string title;
    std::string key;
    int id = 0;
    TextEditor editor;
    bool open = true;
    bool placed = false;
    bool focus = false;
    ImVec2 pos = ImVec2(0.0f, 0.0f);
    script_viewer_window_t(std::string t, std::string k, int window_id)
        : title(std::move(t)), key(std::move(k)), id(window_id)
    {
    }
};

std::vector<script_viewer_window_t> g_script_windows;
std::atomic<int> g_script_window_count{0};

// Floating Properties windows (one per instance).
struct property_window_t
{
    std::string path;
    std::string lua_path;
    int id = 0;
    bool open = true;
    bool placed = false;
    bool focus = false;
    ImVec2 pos = ImVec2(0.0f, 0.0f);
    char filter[64] = {};
    std::string owner;
    std::string active_key;
    std::unordered_map<std::string, std::string> buffers;
    std::unordered_map<std::string, bool> bool_overrides;
    std::unordered_set<std::string> expanded_props;
    uint64_t snapshot_seen = 0;
    uint64_t bool_click_tick = 0;
    uint64_t req_generation = 0;
    int req_node = -1;
    std::string req_path;
    uint64_t force_epoch_seen = 0;
    property_window_t(std::string p, int window_id) : path(std::move(p)), id(window_id) {}
};

std::vector<property_window_t> g_property_windows;
std::atomic<int> g_property_window_count{0};
std::atomic<uint64_t> g_props_force_epoch{0};

enum class editor_tool_t
{
    select = 0,
    move = 1,
    rotate = 2,
    scale = 3,
    none = 4
};

struct tool_overlay_state_t
{
    bool has_target = false;
    bool on_screen = false;
    bool picked = false;
    std::string full_name;
    std::string class_name;
    float sx = 0.0f;
    float sy = 0.0f;
    float ax[3] = {0.0f, 0.0f, 0.0f};
    float ay[3] = {0.0f, 0.0f, 0.0f};
    float ring_x[3][16] = {};
    float ring_y[3][16] = {};
    float world_len = 1.0f;
    uint64_t instance_id = 0;
};

editor_tool_t g_editor_tool = editor_tool_t::none;
char g_tool_selected_key = 0;
char g_tool_highlight_key = 0;
char g_tool_script_keys[6] = {};
std::mutex g_tool_state_mutex;
tool_overlay_state_t g_tool_state;
std::atomic_bool g_tool_poll_pending{false};
std::atomic_bool g_tool_select_pending{false};
std::atomic_bool g_tool_select_failed{false};
std::atomic<uint64_t> g_tool_selection_epoch{0};
std::mutex g_tool_pick_mutex;
std::string g_tool_pick_full_name;
uint64_t g_tool_pick_instance_id = 0;
uint64_t g_tool_pick_serial = 0;

std::atomic<int> g_external_tool_request{4};
std::mutex g_external_selected_mutex;
std::string g_external_selected_full;

std::mutex g_explorer_script_mutex;
std::deque<explorer_script_result_t> g_explorer_script_results;
std::unordered_set<std::string> g_explorer_decompiling;

std::shared_ptr<const tree_snapshot_t> tree_get_snapshot();

// A queued action can outlive the tree snapshot it was captured from (the
// explorer rescans every few seconds). Re-resolve the node by its stable path
// against the current snapshot instead of failing on a stale generation.
bool explorer_resolve_ref(uint64_t& generation, int& node_id, const std::string& path)
{
    auto snap = tree_get_snapshot();
    if (!snap || !snap->valid)
        return false;
    if (generation == snap->generation && node_id >= 0 && node_id < static_cast<int>(snap->nodes.size()) &&
        snap->nodes[node_id].path == path)
        return true;
    for (int i = 0; i < static_cast<int>(snap->nodes.size()); ++i)
    {
        if (snap->nodes[i].path == path)
        {
            generation = snap->generation;
            node_id = i;
            return true;
        }
    }
    return false;
}

uintptr_t explorer_safe_read_ptr(uintptr_t address) noexcept
{
    if (address < 0x10000 || address > 0x7FFFFFFFFFFFULL)
        return 0;
    __try
    {
        return *reinterpret_cast<const uintptr_t*>(address);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return 0;
    }
}

bool explorer_push_ref(lua_State* L, uint64_t generation, int node_id)
{
    if (generation == 0 || g_explorer_generation.load(std::memory_order_acquire) != generation)
        return false;
    lua_pushlightuserdata(L, &g_explorer_ref_key);
    lua_gettable(L, LUA_REGISTRYINDEX);
    bool fresh_table = !lua_istable(L, -1);
    if (!fresh_table && g_explorer_refs_built_generation.load(std::memory_order_acquire) != generation)
    {
        // The snapshot came from the direct-memory scanner, which cannot touch
        // the Lua VM from its worker thread; drop the previous generation's
        // refs instead of resolving node ids against stale userdata.
        lua_pop(L, 1);
        fresh_table = true;
    }
    int table_idx = -1;
    if (fresh_table)
    {
        lua_newtable(L);
        table_idx = lua_gettop(L);
        lua_pushlightuserdata(L, &g_explorer_ref_key);
        lua_pushvalue(L, -2);
        lua_settable(L, LUA_REGISTRYINDEX);
        g_explorer_refs_built_generation.store(generation, std::memory_order_release);
    }
    else
    {
        table_idx = lua_gettop(L);
    }
    lua_rawgeti(L, table_idx, node_id + 1);
    if (lua_isnil(L, -1))
    {
        lua_pop(L, 1);
        auto snap = tree_get_snapshot();
        if (!snap || !snap->valid || snap->generation != generation || node_id < 0 ||
            node_id >= static_cast<int>(snap->nodes.size()) || snap->nodes[node_id].address == 0)
        {
            lua_pop(L, 1);
            return false;
        }
        const tree_node_t& node = snap->nodes[node_id];
        // Reject an address that has been recycled between scan and action.
        const uintptr_t descriptor = explorer_safe_read_ptr(node.address + Offsets::Instance::ClassDescriptor);
        if (!descriptor)
        {
            lua_pop(L, 1);
            return false;
        }
        // A non-null descriptor is not enough: the slot can be reused by a new
        // instance of another class. Re-read the class name through the same
        // SEH-guarded path the scanner used and require it to match the snapshot.
        if (node.class_name.empty() || !explorer_verify_class(static_cast<uint64_t>(node.address), node.class_name))
        {
            lua_pop(L, 1);
            return false;
        }
        Roblox::PushInstance(L, reinterpret_cast<void*>(node.address));
        if (!lua_isuserdata(L, -1))
        {
            lua_pop(L, 2);
            return false;
        }
        lua_pushvalue(L, -1);
        lua_rawseti(L, table_idx, node_id + 1);
    }
    lua_remove(L, table_idx);
    return true;
}

bool explorer_is_script_class(const std::string& cls)
{
    return cls == "Script" || cls == "LocalScript" || cls == "ModuleScript";
}

bool explorer_is_script_container(const std::string& cls)
{
    return cls == "PlayerScripts" || cls == "StarterPlayerScripts" || cls == "CoreScripts";
}

std::string tree_lua_field(lua_State* L, int idx, const char* field)
{
    lua_getfield(L, idx, field);
    std::string out;
    if (lua_isstring(L, -1))
    {
        size_t len = 0;
        const char* str = lua_tolstring(L, -1, &len);
        if (str)
            out.assign(str, len);
    }
    lua_pop(L, 1);
    return out;
}

bool tree_is_identifier(const std::string& value)
{
    if (value.empty())
        return false;
    const unsigned char first = static_cast<unsigned char>(value[0]);
    if (!(std::isalpha(first) || first == '_'))
        return false;
    for (size_t i = 1; i < value.size(); ++i)
    {
        const unsigned char ch = static_cast<unsigned char>(value[i]);
        if (!(std::isalnum(ch) || ch == '_'))
            return false;
    }
    return true;
}

std::string tree_escape_name(const std::string& value)
{
    std::string out;
    out.reserve(value.size() + 4);
    for (char ch : value)
    {
        if (ch == '\\' || ch == '"')
            out.push_back('\\');
        out.push_back(ch);
    }
    return out;
}

std::string tree_child_path(const std::string& parent, const std::string& name, int depth)
{
    const std::string escaped = tree_escape_name(name);
    if (depth == 1)
        return "game:GetService(\"" + escaped + "\")";
    if (tree_is_identifier(name))
        return parent + "." + name;
    return parent + "[\"" + escaped + "\"]";
}

bool explorer_push_instance_state(lua_State* L)
{
    lua_pushlightuserdata(L, &g_explorer_inst_state_key);
    lua_gettable(L, LUA_REGISTRYINDEX);
    if (lua_istable(L, -1))
        return true;
    lua_pop(L, 1);
    lua_newtable(L); // state
    lua_newtable(L); // ids
    lua_newtable(L); // ids metatable
    lua_pushstring(L, "k");
    lua_setfield(L, -2, "__mode");
    lua_setmetatable(L, -2);
    lua_setfield(L, -2, "ids");
    lua_pushinteger(L, 1);
    lua_setfield(L, -2, "next_id");
    lua_pushlightuserdata(L, &g_explorer_inst_state_key);
    lua_pushvalue(L, -2);
    lua_settable(L, LUA_REGISTRYINDEX);
    return true;
}

static std::string tree_lua_error(lua_State* L, const char* fallback)
{
    if (!lua_isstring(L, -1))
        return fallback;
    size_t len = 0;
    const char* text = lua_tolstring(L, -1, &len);
    if (!text || len == 0)
        return fallback;
    return std::string(text, len);
}

void tree_reset_build(lua_State* L)
{
    if (L && g_tree_step_owner == L)
    {
        if (g_tree_step_ref != LUA_NOREF)
            lua_unref(L, g_tree_step_ref);
        if (g_tree_result_ref != LUA_NOREF)
            lua_unref(L, g_tree_result_ref);
        if (g_tree_refs_ref != LUA_NOREF)
            lua_unref(L, g_tree_refs_ref);
    }
    g_tree_step_ref = LUA_NOREF;
    g_tree_result_ref = LUA_NOREF;
    g_tree_refs_ref = LUA_NOREF;
    g_tree_step_owner = nullptr;
    g_tree_build_candidate.reset();
    g_tree_parse_index = 1;
    g_tree_parse_count = 0;
    g_tree_result_truncated = false;
    g_tree_lua_calls = 0;
    g_tree_lua_ms = 0;
    g_tree_parse_calls = 0;
    g_tree_parse_ms = 0;
}

void tree_publish_failure(lua_State* L, int top, const std::string& message)
{
    auto snap = std::make_shared<tree_snapshot_t>();
    snap->fetched_tick = g_tree_build_started_tick ? g_tree_build_started_tick : GetTickCount64();
    snap->build_ms = GetTickCount64() - snap->fetched_tick;
    snap->valid = false;
    snap->error = message.empty() ? "Explorer scan failed" : message;
    {
        std::lock_guard<std::mutex> lock(g_tree_snapshot_mutex);
        g_tree_snapshot = snap;
    }
    tree_reset_build(L);
    g_tree_refresh_pending.store(false);
    lua_settop(L, top);
}

void tree_step_lua(lua_State* L)
{
    const int top = lua_gettop(L);
    if (g_tree_step_owner != L)
    {
        g_tree_step_ref = LUA_NOREF;
        g_tree_result_ref = LUA_NOREF;
        g_tree_refs_ref = LUA_NOREF;
        g_tree_step_owner = nullptr;
        g_tree_build_candidate.reset();
        g_tree_parse_index = 1;
        g_tree_parse_count = 0;
        g_tree_result_truncated = false;
    }

    auto queue_next = []()
    {
        if (g_tree_refresh_pending.load(std::memory_order_acquire))
            module::core::graphics::ui::c_ui::queue_callback([](lua_State* next) { tree_step_lua(next); });
    };

    if (g_tree_result_ref == LUA_NOREF)
    {
        if (g_tree_step_ref == LUA_NOREF)
        {
            g_tree_build_candidate = std::make_shared<tree_snapshot_t>();
            g_tree_build_started_tick = GetTickCount64();
            g_tree_build_candidate->fetched_tick = g_tree_build_started_tick;

            lua_getglobal(L, "loadstring");
            if (!lua_isfunction(L, -1))
            {
                tree_publish_failure(L, top, "loadstring is unavailable");
                return;
            }
            const std::string& explorerSource = EmbeddedScripts::Get(EmbeddedScripts::Id::UiExplorer);
            lua_pushlstring(L, explorerSource.data(), explorerSource.size());
            lua_pushstring(L, "explorer_snapshot");
            if (lua_pcall(L, 2, 1, 0) != LUA_OK)
            {
                std::string message = tree_lua_error(L, "Explorer script failed to compile");
                tree_publish_failure(L, top, message);
                return;
            }
            if (!lua_isfunction(L, -1))
            {
                tree_publish_failure(L, top, "Explorer script did not compile");
                return;
            }
            explorer_push_instance_state(L);
            if (lua_pcall(L, 1, 1, 0) != LUA_OK)
            {
                std::string message = tree_lua_error(L, "Explorer scan failed");
                tree_publish_failure(L, top, message);
                return;
            }
            if (!lua_isfunction(L, -1))
            {
                tree_publish_failure(L, top, "Explorer script returned no step function");
                return;
            }
            g_tree_step_ref = lua_ref(L, -1);
            g_tree_step_owner = L;
            lua_settop(L, top);
        }

        const auto lua_started = std::chrono::steady_clock::now();
        ++g_tree_lua_calls;
        lua_getref(L, g_tree_step_ref);
        if (lua_pcall(L, 0, 2, 0) != LUA_OK)
        {
            std::string message = tree_lua_error(L, "Explorer scan failed");
            tree_publish_failure(L, top, message);
            return;
        }

        if (lua_isnil(L, -2))
        {
            lua_settop(L, top);
            queue_next();
            return;
        }

        if (!lua_istable(L, -2))
        {
            tree_publish_failure(L, top, "Explorer script returned no table");
            return;
        }

        g_tree_lua_ms += static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - lua_started)
                .count());
        lua_pushvalue(L, -2);
        g_tree_result_ref = lua_ref(L, -1);
        lua_pop(L, 1);
        g_tree_result_truncated = lua_toboolean(L, -1) != 0;
        lua_newtable(L);
        g_tree_refs_ref = lua_ref(L, -1);
        lua_pop(L, 1);
        lua_settop(L, top);
        if (g_tree_step_ref != LUA_NOREF)
        {
            lua_unref(L, g_tree_step_ref);
            g_tree_step_ref = LUA_NOREF;
        }
        if (!g_tree_build_candidate)
            g_tree_build_candidate = std::make_shared<tree_snapshot_t>();
        g_tree_parse_index = 1;
        g_tree_step_owner = L;
        lua_getref(L, g_tree_result_ref);
        g_tree_parse_count = static_cast<int>(lua_objlen(L, -1));
        lua_pop(L, 1);
        if (g_tree_build_candidate->fetched_tick == 0)
            g_tree_build_candidate->fetched_tick = GetTickCount64();
        g_tree_build_candidate->nodes.reserve(static_cast<size_t>(g_tree_parse_count));
    }

    lua_getref(L, g_tree_result_ref);
    const int table_idx = lua_gettop(L);
    lua_getref(L, g_tree_refs_ref);
    const int refs_idx = lua_gettop(L);
    auto snap = g_tree_build_candidate ? g_tree_build_candidate : std::make_shared<tree_snapshot_t>();
    const auto read_field = [&](int item_idx, int field_idx) -> std::string
    {
        lua_rawgeti(L, item_idx, field_idx);
        std::string value;
        if (lua_isstring(L, -1))
        {
            size_t len = 0;
            const char* str = lua_tolstring(L, -1, &len);
            if (str)
                value.assign(str, len);
        }
        lua_pop(L, 1);
        return value;
    };

    const auto parse_started = std::chrono::steady_clock::now();
    ++g_tree_parse_calls;
    while (g_tree_parse_index <= g_tree_parse_count)
    {
        const int i = g_tree_parse_index;
        lua_rawgeti(L, table_idx, i);
        if (!lua_istable(L, -1))
        {
            lua_pop(L, 1);
            g_tree_parse_index = i + 1;
            continue;
        }
        const int item_idx = lua_gettop(L);
        tree_node_t node;
        node.name = read_field(item_idx, 1);
        node.class_name = read_field(item_idx, 2);
        lua_rawgeti(L, item_idx, 3);
        const int parent_out = lua_isnumber(L, -1) ? static_cast<int>(lua_tointeger(L, -1)) : 0;
        lua_pop(L, 1);
        lua_rawgeti(L, item_idx, 5);
        node.instance_id = lua_isnumber(L, -1) ? static_cast<uint64_t>(lua_tointeger(L, -1)) : 0;
        lua_pop(L, 1);
        if (node.instance_id == 0)
            node.instance_id = 0x40000000ull + static_cast<uint64_t>(i);
        if (node.name.empty())
            node.name = node.class_name.empty() ? "Instance" : node.class_name;
        if (parent_out > 0 && parent_out - 1 < static_cast<int>(snap->nodes.size()))
        {
            node.parent = parent_out - 1;
            node.depth = snap->nodes[node.parent].depth + 1;
            node.lua_path = tree_child_path(snap->nodes[node.parent].lua_path, node.name, node.depth);
        }
        else
        {
            node.parent = -1;
            node.depth = 0;
            node.lua_path = (i == 1) ? "game" : node.name;
        }
        node.path = node.lua_path + "#" + std::to_string(node.instance_id);
        const int node_id = static_cast<int>(snap->nodes.size());
        snap->nodes.push_back(std::move(node));
        if (snap->nodes[node_id].parent >= 0)
            snap->nodes[snap->nodes[node_id].parent].children.push_back(node_id);
        lua_rawgeti(L, item_idx, 4);
        if (!lua_isnil(L, -1))
            lua_rawseti(L, refs_idx, node_id + 1);
        else
            lua_pop(L, 1);
        lua_pop(L, 1);
        g_tree_parse_index = i + 1;
        if ((i % 16) == 0)
        {
            const auto elapsed =
                std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - parse_started)
                    .count();
            // Share the game thread with the Lua scan (3ms) so the Explorer
            // snapshot lands quickly without a multi-frame freeze.
            if (elapsed >= 2500)
                break;
        }
    }
    g_tree_parse_ms += static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - parse_started)
            .count() /
        1000);
    lua_settop(L, top);
    if (g_tree_parse_index <= g_tree_parse_count)
    {
        queue_next();
        return;
    }

    lua_getref(L, g_tree_refs_ref);
    lua_pushlightuserdata(L, &g_explorer_ref_key);
    lua_pushvalue(L, -2);
    lua_settable(L, LUA_REGISTRYINDEX);
    lua_pop(L, 1);
    snap->truncated = g_tree_result_truncated;
    const uint64_t generation = g_explorer_generation.load(std::memory_order_relaxed) + 1;
    g_explorer_generation.store(generation, std::memory_order_release);
    g_explorer_refs_built_generation.store(generation, std::memory_order_release);
    snap->generation = generation;
    snap->valid = true;
    snap->build_ms = GetTickCount64() - g_tree_build_started_tick;
    LOG_INFO("Explorer",
             "snapshot ready: nodes=%zu build_ms=%llu lua_calls=%llu lua_ms=%llu parse_calls=%llu parse_ms=%llu "
             "truncated=%d",
             snap->nodes.size(), static_cast<unsigned long long>(snap->build_ms),
             static_cast<unsigned long long>(g_tree_lua_calls), static_cast<unsigned long long>(g_tree_lua_ms),
             static_cast<unsigned long long>(g_tree_parse_calls), static_cast<unsigned long long>(g_tree_parse_ms),
             snap->truncated ? 1 : 0);
    {
        std::lock_guard<std::mutex> lock(g_tree_snapshot_mutex);
        g_tree_snapshot = snap;
    }
    tree_reset_build(L);
    g_tree_refresh_pending.store(false);
    lua_settop(L, top);
}

void tree_publish_memory_scan(const explorer_scan_result_t& scan, uint64_t started_tick)
{
    auto snap = std::make_shared<tree_snapshot_t>();
    snap->nodes.reserve(scan.nodes.size());
    for (size_t i = 0; i < scan.nodes.size(); ++i)
    {
        const explorer_scan_node_t& src = scan.nodes[i];
        tree_node_t node;
        node.name = src.name;
        node.class_name = src.class_name;
        node.address = static_cast<uintptr_t>(src.address);
        node.instance_id = src.address;
        node.parent = src.parent;
        if (src.parent >= 0 && static_cast<size_t>(src.parent) < snap->nodes.size())
        {
            node.depth = snap->nodes[src.parent].depth + 1;
            node.lua_path = tree_child_path(snap->nodes[src.parent].lua_path, node.name, node.depth);
        }
        else
        {
            node.parent = -1;
            node.depth = 0;
            node.lua_path = (i == 0) ? "game" : node.name;
        }
        node.path = node.lua_path + "#" + std::to_string(node.instance_id);
        const int node_id = static_cast<int>(snap->nodes.size());
        snap->nodes.push_back(std::move(node));
        if (snap->nodes[node_id].parent >= 0)
            snap->nodes[snap->nodes[node_id].parent].children.push_back(node_id);
    }
    snap->truncated = scan.truncated;
    snap->fetched_tick = started_tick;
    snap->build_ms = GetTickCount64() - started_tick;
    const uint64_t generation = g_explorer_generation.load(std::memory_order_relaxed) + 1;
    g_explorer_generation.store(generation, std::memory_order_release);
    snap->generation = generation;
    snap->valid = true;
    LOG_INFO("Explorer", "memory snapshot ready: nodes=%zu build_ms=%llu name_kind=%d name_off=0x%llX truncated=%d",
             snap->nodes.size(), static_cast<unsigned long long>(snap->build_ms), scan.name_kind,
             static_cast<unsigned long long>(scan.name_offset), snap->truncated ? 1 : 0);
    {
        std::string sample;
        const size_t sampleCount = snap->nodes.size() < 8 ? snap->nodes.size() : 8;
        for (size_t i = 0; i < sampleCount; ++i)
        {
            if (i > 0)
                sample += ", ";
            sample += snap->nodes[i].class_name;
            sample += ":";
            sample += snap->nodes[i].name;
        }
        LOG_INFO("Explorer", "memory snapshot sample: %s", sample.c_str());
    }
    {
        std::lock_guard<std::mutex> lock(g_tree_snapshot_mutex);
        g_tree_snapshot = snap;
    }
    g_tree_refresh_pending.store(false, std::memory_order_release);
}

void tree_request_refresh()
{
    if (g_tree_refresh_pending.exchange(true))
        return;
    if (g_tree_memory_scan_running.exchange(true))
        return;
    // Reap the previous worker before starting a new one instead of detaching
    // threads that can outlive the module or race a new scan.
    if (g_tree_scan_thread.joinable())
        g_tree_scan_thread.join();
    g_tree_scan_cancel.store(false, std::memory_order_release);
    g_tree_scan_thread = std::thread(
        []()
        {
            const uint64_t started = GetTickCount64();
            explorer_scan_result_t scan = explorer_scan_datamodel(25000, &g_tree_scan_cancel);
            if (g_tree_scan_cancel.load(std::memory_order_acquire))
            {
                g_tree_memory_scan_running.store(false, std::memory_order_release);
                return;
            }
            if (!scan.ok)
            {
                g_tree_memory_scan_running.store(false, std::memory_order_release);
                // Offset probe failed for this client build: keep the pending
                // flag set so the Lua scanner can run its multi-frame path.
                module::core::graphics::ui::c_ui::queue_callback([](lua_State* L) { tree_step_lua(L); });
                return;
            }
            tree_publish_memory_scan(scan, started);
            g_tree_memory_scan_running.store(false, std::memory_order_release);
        });
}

std::shared_ptr<const tree_snapshot_t> tree_get_snapshot()
{
    std::lock_guard<std::mutex> lock(g_tree_snapshot_mutex);
    return g_tree_snapshot;
}

int explorer_input_text_resize(ImGuiInputTextCallbackData* data)
{
    if (data->EventFlag == ImGuiInputTextFlags_CallbackResize)
    {
        auto* str = static_cast<std::string*>(data->UserData);
        str->resize(static_cast<size_t>(data->BufTextLen));
        data->Buf = str->data();
    }
    return 0;
}

bool explorer_input_text(const char* label, std::string* str, ImGuiInputTextFlags flags = 0)
{
    return ImGui::InputText(label, str->data(), str->capacity() + 1, flags | ImGuiInputTextFlags_CallbackResize,
                            explorer_input_text_resize, str);
}

// The property display for a Color3 is "#RRGGBB"; anything else is plain text.
bool explorer_hex_color(const std::string& text, ImU32* out, unsigned* rgb = nullptr)
{
    if (text.size() != 7 || text[0] != '#')
        return false;
    unsigned r = 0, g = 0, b = 0;
    if (sscanf_s(text.c_str() + 1, "%2x%2x%2x", &r, &g, &b) != 3)
        return false;
    *out = IM_COL32(r, g, b, 255);
    if (rgb)
    {
        rgb[0] = r;
        rgb[1] = g;
        rgb[2] = b;
    }
    return true;
}

int explorer_setfield_lua(lua_State* L)
{
    const char* property = lua_tostring(L, 2);
    if (!property)
    {
        lua_pushstring(L, "invalid property name");
        lua_error(L);
        return 0;
    }
    lua_setfield(L, 1, property);
    return 0;
}

int explorer_collect_props_lua(lua_State* L)
{
    auto* out = static_cast<props_snapshot_t*>(lua_touserdata(L, lua_upvalueindex(1)));
    if (!out)
        return 0;

    // Embedded Lua source: EmbeddedScripts::Id::UiProperties

    const int top = lua_gettop(L);
    if (!explorer_push_ref(L, out->generation, out->node_id))
    {
        out->valid = false;
        out->error = "Instance is no longer available";
        lua_settop(L, top);
        return 0;
    }
    const int inst_idx = lua_gettop(L);

    lua_getglobal(L, "loadstring");
    if (!lua_isfunction(L, -1))
    {
        out->valid = false;
        out->error = "loadstring is unavailable";
        lua_settop(L, top);
        return 0;
    }
    const std::string& propertiesSource = EmbeddedScripts::Get(EmbeddedScripts::Id::UiProperties);
    lua_pushlstring(L, propertiesSource.data(), propertiesSource.size());
    lua_pushstring(L, "explorer_properties");
    if (lua_pcall(L, 2, 1, 0) != LUA_OK)
    {
        const char* err = lua_tostring(L, -1);
        out->valid = false;
        out->error = err ? err : "Property script failed to compile";
        lua_settop(L, top);
        return 0;
    }
    if (!lua_isfunction(L, -1))
    {
        out->valid = false;
        out->error = "Property script did not compile";
        lua_settop(L, top);
        return 0;
    }
    lua_pushvalue(L, inst_idx);
    if (lua_pcall(L, 1, 1, 0) != LUA_OK)
    {
        const char* err = lua_tostring(L, -1);
        out->valid = false;
        out->error = err ? err : "Property scan failed";
        lua_settop(L, top);
        return 0;
    }
    if (!lua_istable(L, -1))
    {
        out->valid = false;
        out->error = "Property scan returned no table";
        lua_settop(L, top);
        return 0;
    }

    const int table_idx = lua_gettop(L);
    const int count = static_cast<int>(lua_objlen(L, table_idx));
    out->props.reserve(static_cast<size_t>(count));
    for (int i = 1; i <= count; ++i)
    {
        lua_rawgeti(L, table_idx, i);
        if (!lua_istable(L, -1))
        {
            lua_pop(L, 1);
            continue;
        }
        prop_entry_t entry;

        lua_rawgeti(L, -1, 1);
        if (lua_isstring(L, -1))
        {
            size_t len = 0;
            const char* text = lua_tolstring(L, -1, &len);
            if (text)
                entry.name.assign(text, len);
        }
        lua_pop(L, 1);

        lua_rawgeti(L, -1, 2);
        if (lua_isstring(L, -1))
        {
            size_t len = 0;
            const char* text = lua_tolstring(L, -1, &len);
            if (text)
                entry.text.assign(text, len);
        }
        lua_pop(L, 1);

        lua_rawgeti(L, -1, 3);
        entry.kind = lua_isnumber(L, -1) ? static_cast<int>(lua_tointeger(L, -1)) : 0;
        lua_pop(L, 1);

        lua_rawgeti(L, -1, 4);
        entry.bool_value = lua_toboolean(L, -1) != 0;
        lua_pop(L, 1);

        lua_rawgeti(L, -1, 5);
        if (lua_isstring(L, -1))
        {
            size_t len = 0;
            const char* text = lua_tolstring(L, -1, &len);
            if (text)
                entry.display.assign(text, len);
        }
        lua_pop(L, 1);
        if (entry.display.empty())
            entry.display = entry.text;

        if (!entry.name.empty())
            out->props.push_back(std::move(entry));
        lua_pop(L, 1);
    }

    out->valid = true;
    out->fetched_tick = GetTickCount64();
    out->serial = g_props_serial.fetch_add(1, std::memory_order_relaxed) + 1;
    lua_settop(L, top);
    return 0;
}

void props_request_refresh(uint64_t generation, int node_id, std::string path)
{
    if (g_props_request_pending.exchange(true))
        return;
    module::core::graphics::ui::c_ui::queue_callback(
        [generation, node_id, path = std::move(path)](lua_State* L)
        {
            auto out = std::make_shared<props_snapshot_t>();
            out->generation = generation;
            out->node_id = node_id;
            out->path = path;
            const int top = lua_gettop(L);
            lua_pushlightuserdata(L, out.get());
            lua_pushcclosure(L, explorer_collect_props_lua, ("explorer_props"), 1);
            if (lua_pcall(L, 0, 0, 0) != LUA_OK)
            {
                const char* err = lua_tostring(L, -1);
                out->valid = false;
                out->error = err ? err : "Property scan failed";
                lua_pop(L, 1);
            }
            lua_settop(L, top);
            {
                std::lock_guard<std::mutex> lock(g_props_snapshot_mutex);
                g_props_snapshots[out->path] = out;
            }
            g_props_request_pending.store(false, std::memory_order_release);
        });
}

std::shared_ptr<const props_snapshot_t> props_get_snapshot(const std::string& path)
{
    std::lock_guard<std::mutex> lock(g_props_snapshot_mutex);
    auto it = g_props_snapshots.find(path);
    return it == g_props_snapshots.end() ? nullptr : it->second;
}

void explorer_queue_set_property(uint64_t generation, int node_id, std::string path, std::string name, std::string text,
                                 int kind, bool bool_value)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [generation, node_id, path = std::move(path), name = std::move(name), text = std::move(text), kind,
         bool_value](lua_State* L)
        {
            const int top = lua_gettop(L);
            uint64_t gen = generation;
            int node = node_id;
            if (!explorer_resolve_ref(gen, node, path) || !explorer_push_ref(L, gen, node))
            {
                module::core::graphics::ui::c_ui::queue_toast("Explorer", "Instance is no longer available");
                lua_settop(L, top);
                return;
            }
            const int inst_idx = lua_gettop(L);
            int val_idx = 0;
            if (kind == 3)
            {
                lua_pushboolean(L, bool_value ? 1 : 0);
                val_idx = lua_gettop(L);
            }
            else
            {
                bool got = false;
                lua_getglobal(L, "loadstring");
                if (lua_isfunction(L, -1))
                {
                    const std::string expr = "return " + text;
                    lua_pushlstring(L, expr.c_str(), expr.size());
                    lua_pushstring(L, "explorer_prop_value");
                    if (lua_pcall(L, 2, 1, 0) == LUA_OK && lua_isfunction(L, -1))
                    {
                        if (lua_pcall(L, 0, 1, 0) == LUA_OK)
                        {
                            val_idx = lua_gettop(L);
                            got = true;
                        }
                        else
                        {
                            lua_pop(L, 1);
                        }
                    }
                    else
                    {
                        lua_pop(L, 1);
                    }
                }
                else
                {
                    lua_pop(L, 1);
                }
                if (!got)
                {
                    lua_settop(L, inst_idx);
                    if (kind == 2)
                    {
                        lua_pushlstring(L, text.c_str(), text.size());
                        val_idx = lua_gettop(L);
                    }
                    else
                    {
                        module::core::graphics::ui::c_ui::queue_toast("Explorer", "Invalid value for " + name);
                        lua_settop(L, top);
                        return;
                    }
                }
            }

            bool setter_ok = false;
            std::string set_error;
            lua_getglobal(L, "loadstring");
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                set_error = "loadstring is unavailable";
            }
            else
            {
                static const char* kSetPropertyScript = "local inst, prop, value = ...\ninst[prop] = value";
                lua_pushlstring(L, kSetPropertyScript, strlen(kSetPropertyScript));
                lua_pushstring(L, "explorer_set_property");
                if (lua_pcall(L, 2, 1, 0) != LUA_OK || !lua_isfunction(L, -1))
                {
                    const char* err = lua_tostring(L, -1);
                    if (err && *err)
                        set_error = err;
                    lua_pop(L, 1);
                }
                else
                {
                    lua_pushvalue(L, inst_idx);
                    lua_pushlstring(L, name.c_str(), name.size());
                    lua_pushvalue(L, val_idx);
                    if (lua_pcall(L, 3, 0, 0) == LUA_OK)
                    {
                        setter_ok = true;
                    }
                    else
                    {
                        const char* err = lua_tostring(L, -1);
                        if (err && *err)
                            set_error = err;
                        lua_pop(L, 1);
                    }
                }
            }
            if (setter_ok)
            {
                module::core::graphics::ui::c_ui::queue_toast("Explorer", "Updated " + name);
                if (name == "Name" || name == "Parent")
                    g_tree_force_refresh.store(true);
            }
            else
            {
                std::string message = "Failed to set " + name;
                if (!set_error.empty())
                    message += ": " + set_error;
                module::core::graphics::ui::c_ui::queue_toast("Explorer", message);
            }
            g_props_force_epoch.fetch_add(1, std::memory_order_relaxed);
            lua_settop(L, top);
        });
}

void explorer_queue_delete(uint64_t generation, int node_id, std::string name)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [generation, node_id, name = std::move(name)](lua_State* L)
        {
            const int top = lua_gettop(L);
            if (!explorer_push_ref(L, generation, node_id))
            {
                module::core::graphics::ui::c_ui::queue_toast("Explorer", "Instance is no longer available");
                lua_settop(L, top);
                return;
            }
            const int inst_idx = lua_gettop(L);
            lua_getglobal(L, "loadstring");
            if (!lua_isfunction(L, -1))
            {
                lua_pop(L, 1);
                module::core::graphics::ui::c_ui::queue_toast("Explorer", "loadstring is unavailable");
                lua_settop(L, top);
                return;
            }
            static const char* kDestroyScript = "local inst = ...\nif inst then inst:Destroy() end";
            lua_pushlstring(L, kDestroyScript, strlen(kDestroyScript));
            lua_pushstring(L, "explorer_destroy");
            if (lua_pcall(L, 2, 1, 0) != LUA_OK || !lua_isfunction(L, -1))
            {
                const char* err = lua_tostring(L, -1);
                std::string message = "Failed to delete " + name;
                if (err && *err)
                    message += ": " + std::string(err);
                lua_pop(L, 1);
                lua_settop(L, top);
                module::core::graphics::ui::c_ui::queue_toast("Explorer", message);
                return;
            }
            lua_pushvalue(L, inst_idx);
            if (lua_pcall(L, 1, 0, 0) == LUA_OK)
            {
                module::core::graphics::ui::c_ui::queue_toast("Explorer", "Deleted " + name);
                g_tree_force_refresh.store(true);
            }
            else
            {
                const char* err = lua_tostring(L, -1);
                std::string message = "Failed to delete " + name;
                if (err && *err)
                    message += ": " + std::string(err);
                module::core::graphics::ui::c_ui::queue_toast("Explorer", message);
            }
            lua_settop(L, top);
        });
}

// Embedded Lua source: EmbeddedScripts::Id::UiToolHelpers

const char* kToolPollBody = "local inst = ...\nreturn make_state(inst)";

const char* kToolMoveAxisBody = "local inst, axis, delta = ...\n"
                                "local cf = get_cf(inst)\n"
                                "if not cf then return { has_target = false } end\n"
                                "local off\n"
                                "if axis == 1 then off = Vector3.new(delta, 0, 0)\n"
                                "elseif axis == 2 then off = Vector3.new(0, delta, 0)\n"
                                "else off = Vector3.new(0, 0, delta) end\n"
                                "set_cf(inst, CFrame.new(cf.Position + off) * (cf - cf.Position))\n"
                                "return make_state(inst)";

const char* kToolMovePlaneBody = "local inst, dx, dy = ...\n"
                                 "local cf = get_cf(inst)\n"
                                 "local cam = get_cam()\n"
                                 "if not cf or not cam then return { has_target = false } end\n"
                                 "local dist = (cf.Position - cam.CFrame.Position).Magnitude\n"
                                 "local vh = 1080\n"
                                 "local okv, vs = pcall(function() return cam.ViewportSize end)\n"
                                 "if okv and vs and vs.Y > 0 then vh = vs.Y end\n"
                                 "local fov = math.rad(cam.FieldOfView or 70)\n"
                                 "local wpp = 2 * math.tan(fov * 0.5) * dist / vh\n"
                                 "local off = cam.CFrame.RightVector * (dx * wpp) + cam.CFrame.UpVector * (-dy * wpp)\n"
                                 "set_cf(inst, CFrame.new(cf.Position + off) * (cf - cf.Position))\n"
                                 "return make_state(inst)";

const char* kToolRotateBody = "local inst, axis, angle = ...\n"
                              "local cf = get_cf(inst)\n"
                              "if not cf then return { has_target = false } end\n"
                              "local pos = cf.Position\n"
                              "local rot\n"
                              "if axis == 1 then rot = CFrame.Angles(-angle, 0, 0)\n"
                              "elseif axis == 2 then rot = CFrame.Angles(0, -angle, 0)\n"
                              "else rot = CFrame.Angles(0, 0, angle) end\n"
                              "set_cf(inst, CFrame.new(pos) * rot * (cf - pos))\n"
                              "return make_state(inst)";

const char* kToolScaleBody =
    "local inst, axis, factor = ...\n"
    "local ok, size = pcall(function() return inst.Size end)\n"
    "if ok and typeof(size) == 'Vector3' then\n"
    "    local sx, sy, sz = size.X, size.Y, size.Z\n"
    "    if axis == 1 then sx = sx * factor elseif axis == 2 then sy = sy * factor else sz = sz * factor end\n"
    "    pcall(function() inst.Size = Vector3.new(math.max(0.05, sx), math.max(0.05, sy), math.max(0.05, sz)) end)\n"
    "end\n"
    "return make_state(inst)";

// Embedded Lua source: EmbeddedScripts::Id::UiToolPick

bool tool_push_selected(lua_State* L)
{
    lua_pushlightuserdata(L, &g_tool_selected_key);
    lua_gettable(L, LUA_REGISTRYINDEX);
    if (lua_type(L, -1) != LUA_TUSERDATA)
    {
        lua_pop(L, 1);
        return false;
    }
    return true;
}

void tool_store_selected(lua_State* L, int idx)
{
    idx = lua_absindex(L, idx);
    lua_pushlightuserdata(L, &g_tool_selected_key);
    lua_pushvalue(L, idx);
    lua_settable(L, LUA_REGISTRYINDEX);
}

void tool_clear_highlight(lua_State* L)
{
    const int top = lua_gettop(L);
    lua_pushlightuserdata(L, &g_tool_highlight_key);
    lua_gettable(L, LUA_REGISTRYINDEX);
    if (lua_type(L, -1) == LUA_TUSERDATA)
    {
        lua_getfield(L, -1, "Destroy");
        if (lua_isfunction(L, -1))
        {
            lua_pushvalue(L, -2);
            lua_pcall(L, 1, 0, 0);
        }
        else
        {
            lua_pop(L, 1);
        }
    }
    lua_pushlightuserdata(L, &g_tool_highlight_key);
    lua_pushnil(L);
    lua_settable(L, LUA_REGISTRYINDEX);
    lua_settop(L, top);
}

void tool_apply_highlight(lua_State* L, int inst_idx)
{
    tool_clear_highlight(L);
    const int top = lua_gettop(L);
    inst_idx = lua_absindex(L, inst_idx);
    static const char* kHighlightScript =
        "local inst = ...\n"
        "local ok, hl = pcall(function()\n"
        "    local h = Instance.new('Highlight')\n"
        "    h.Name = 'OreoSelection'\n"
        "    h.Adornee = inst\n"
        "    h.FillColor = Color3.fromRGB(85, 150, 255)\n"
        "    h.FillTransparency = 0.72\n"
        "    h.OutlineColor = Color3.fromRGB(130, 200, 255)\n"
        "    h.OutlineTransparency = 0\n"
        "    pcall(function() h.DepthMode = Enum.HighlightDepthMode.AlwaysOnTop end)\n"
        "    h.Parent = workspace\n"
        "    return h\n"
        "end)\n"
        "if ok then return hl end\n"
        "return nil\n";
    lua_getglobal(L, "loadstring");
    if (!lua_isfunction(L, -1))
    {
        lua_settop(L, top);
        return;
    }
    lua_pushlstring(L, kHighlightScript, strlen(kHighlightScript));
    lua_pushstring(L, "oreo_highlight");
    if (lua_pcall(L, 2, 1, 0) != LUA_OK || !lua_isfunction(L, -1))
    {
        lua_settop(L, top);
        return;
    }
    lua_pushvalue(L, inst_idx);
    if (lua_pcall(L, 1, 1, 0) != LUA_OK || lua_type(L, -1) != LUA_TUSERDATA)
    {
        lua_settop(L, top);
        return;
    }
    lua_pushlightuserdata(L, &g_tool_highlight_key);
    lua_pushvalue(L, -2);
    lua_settable(L, LUA_REGISTRYINDEX);
    lua_settop(L, top);
}

bool tool_load_script(lua_State* L, int script_id, const char* body)
{
    const int top = lua_gettop(L);
    lua_pushlightuserdata(L, &g_tool_script_keys[script_id]);
    lua_gettable(L, LUA_REGISTRYINDEX);
    if (lua_isfunction(L, -1))
        return true;
    lua_settop(L, top);

    const std::string source = EmbeddedScripts::Get(EmbeddedScripts::Id::UiToolHelpers) + body;
    lua_getglobal(L, "loadstring");
    if (!lua_isfunction(L, -1))
    {
        lua_settop(L, top);
        return false;
    }
    lua_pushlstring(L, source.data(), source.size());
    lua_pushstring(L, "oreo_tool");
    if (lua_pcall(L, 2, 1, 0) != LUA_OK)
    {
        lua_settop(L, top);
        return false;
    }
    if (!lua_isfunction(L, -1))
    {
        lua_settop(L, top);
        return false;
    }
    // Cache the compiled chunk in the registry keyed by script slot.
    lua_pushlightuserdata(L, &g_tool_script_keys[script_id]);
    lua_pushvalue(L, -2);
    lua_settable(L, LUA_REGISTRYINDEX);
    return true;
}

void tool_read_state(lua_State* L, int idx, tool_overlay_state_t& out)
{
    idx = lua_absindex(L, idx);
    auto get_bool = [&](const char* field) -> bool
    {
        lua_getfield(L, idx, field);
        const bool value = lua_toboolean(L, -1) != 0;
        lua_pop(L, 1);
        return value;
    };
    auto get_num = [&](const char* field, float def = 0.0f) -> float
    {
        lua_getfield(L, idx, field);
        const float value = lua_isnumber(L, -1) ? static_cast<float>(lua_tonumber(L, -1)) : def;
        lua_pop(L, 1);
        return value;
    };
    auto get_str = [&](const char* field) -> std::string
    {
        lua_getfield(L, idx, field);
        std::string value;
        if (lua_isstring(L, -1))
        {
            size_t len = 0;
            const char* str = lua_tolstring(L, -1, &len);
            if (str)
                value.assign(str, len);
        }
        lua_pop(L, 1);
        return value;
    };
    out.has_target = get_bool("has_target");
    out.picked = get_bool("picked");
    out.on_screen = get_bool("on");
    out.sx = get_num("sx");
    out.sy = get_num("sy");
    out.ax[0] = get_num("x1");
    out.ay[0] = get_num("y1");
    out.ax[1] = get_num("x2");
    out.ay[1] = get_num("y2");
    out.ax[2] = get_num("x3");
    out.ay[2] = get_num("y3");
    out.world_len = get_num("world_len", 1.0f);
    out.full_name = get_str("full_name");
    out.class_name = get_str("class_name");
    lua_getfield(L, idx, "instance_id");
    out.instance_id = lua_isnumber(L, -1) ? static_cast<uint64_t>(lua_tointeger(L, -1)) : 0;
    lua_pop(L, 1);
    for (int a = 0; a < 3; ++a)
        for (int i = 0; i < 16; ++i)
        {
            out.ring_x[a][i] = 0.0f;
            out.ring_y[a][i] = 0.0f;
        }
    auto read_rings = [&](const char* field, float (&dest)[3][16])
    {
        lua_getfield(L, idx, field);
        if (lua_istable(L, -1))
        {
            const int table_idx = lua_gettop(L);
            for (int a = 0; a < 3; ++a)
            {
                lua_rawgeti(L, table_idx, a + 1);
                if (lua_istable(L, -1))
                {
                    const int axis_idx = lua_gettop(L);
                    for (int i = 0; i < 16; ++i)
                    {
                        lua_rawgeti(L, axis_idx, i + 1);
                        if (lua_isnumber(L, -1))
                            dest[a][i] = static_cast<float>(lua_tonumber(L, -1));
                        lua_pop(L, 1);
                    }
                }
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    };
    read_rings("ring_x", out.ring_x);
    read_rings("ring_y", out.ring_y);
}

void tool_store_state(const tool_overlay_state_t& st)
{
    std::lock_guard<std::mutex> lock(g_tool_state_mutex);
    g_tool_state = st;
}

void tool_queue_clear_selection()
{
    const uint64_t token = g_tool_selection_epoch.fetch_add(1, std::memory_order_relaxed) + 1;
    {
        tool_overlay_state_t empty;
        tool_store_state(empty);
    }
    module::core::graphics::ui::c_ui::queue_callback(
        [token](lua_State* L)
        {
            if (g_tool_selection_epoch.load(std::memory_order_relaxed) != token)
                return;
            const int top = lua_gettop(L);
            tool_clear_highlight(L);
            lua_pushlightuserdata(L, &g_tool_selected_key);
            lua_pushnil(L);
            lua_settable(L, LUA_REGISTRYINDEX);
            lua_settop(L, top);
        });
}

void tool_queue_select_tree(uint64_t generation, int node_id)
{
    g_tool_select_pending.store(true, std::memory_order_relaxed);
    const uint64_t token = g_tool_selection_epoch.fetch_add(1, std::memory_order_relaxed) + 1;
    module::core::graphics::ui::c_ui::queue_callback(
        [generation, node_id, token](lua_State* L)
        {
            if (g_tool_selection_epoch.load(std::memory_order_relaxed) != token)
            {
                g_tool_select_failed.store(false, std::memory_order_relaxed);
                g_tool_select_pending.store(false, std::memory_order_release);
                return;
            }
            const int top = lua_gettop(L);
            bool ok = false;
            if (explorer_push_ref(L, generation, node_id))
            {
                tool_store_selected(L, -1);
                tool_apply_highlight(L, -1);
                lua_pop(L, 1);
                ok = true;
            }
            lua_settop(L, top);
            g_tool_select_failed.store(!ok, std::memory_order_relaxed);
            g_tool_select_pending.store(false, std::memory_order_release);
        });
}

void tool_request_poll()
{
    if (g_tool_poll_pending.exchange(true))
        return;
    module::core::graphics::ui::c_ui::queue_callback(
        [](lua_State* L)
        {
            const int top = lua_gettop(L);
            tool_overlay_state_t st;
            if (tool_push_selected(L))
            {
                if (tool_load_script(L, 0, kToolPollBody))
                {
                    lua_insert(L, -2);
                    if (lua_pcall(L, 1, 1, 0) == LUA_OK && lua_istable(L, -1))
                        tool_read_state(L, -1, st);
                }
            }
            lua_settop(L, top);
            tool_store_state(st);
            g_tool_poll_pending.store(false, std::memory_order_release);
        });
}

void tool_queue_move_axis(int axis, float delta)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [axis, delta](lua_State* L)
        {
            const int top = lua_gettop(L);
            if (tool_push_selected(L) && tool_load_script(L, 1, kToolMoveAxisBody))
            {
                lua_insert(L, -2);
                lua_pushinteger(L, axis);
                lua_pushnumber(L, delta);
                if (lua_pcall(L, 3, 1, 0) == LUA_OK && lua_istable(L, -1))
                {
                    tool_overlay_state_t st;
                    tool_read_state(L, -1, st);
                    tool_store_state(st);
                }
            }
            lua_settop(L, top);
        });
}

void tool_queue_move_plane(float dx, float dy)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [dx, dy](lua_State* L)
        {
            const int top = lua_gettop(L);
            if (tool_push_selected(L) && tool_load_script(L, 2, kToolMovePlaneBody))
            {
                lua_insert(L, -2);
                lua_pushnumber(L, dx);
                lua_pushnumber(L, dy);
                if (lua_pcall(L, 3, 1, 0) == LUA_OK && lua_istable(L, -1))
                {
                    tool_overlay_state_t st;
                    tool_read_state(L, -1, st);
                    tool_store_state(st);
                }
            }
            lua_settop(L, top);
        });
}

void tool_queue_rotate(int axis, float angle)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [axis, angle](lua_State* L)
        {
            const int top = lua_gettop(L);
            if (tool_push_selected(L) && tool_load_script(L, 3, kToolRotateBody))
            {
                lua_insert(L, -2);
                lua_pushinteger(L, axis);
                lua_pushnumber(L, angle);
                if (lua_pcall(L, 3, 1, 0) == LUA_OK && lua_istable(L, -1))
                {
                    tool_overlay_state_t st;
                    tool_read_state(L, -1, st);
                    tool_store_state(st);
                }
            }
            lua_settop(L, top);
        });
}

void tool_queue_scale(int axis, float factor)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [axis, factor](lua_State* L)
        {
            const int top = lua_gettop(L);
            if (tool_push_selected(L) && tool_load_script(L, 4, kToolScaleBody))
            {
                lua_insert(L, -2);
                lua_pushinteger(L, axis);
                lua_pushnumber(L, factor);
                if (lua_pcall(L, 3, 1, 0) == LUA_OK && lua_istable(L, -1))
                {
                    tool_overlay_state_t st;
                    tool_read_state(L, -1, st);
                    tool_store_state(st);
                }
            }
            lua_settop(L, top);
        });
}

void tool_queue_pick(float mx, float my)
{
    const uint64_t token = g_tool_selection_epoch.fetch_add(1, std::memory_order_relaxed) + 1;
    module::core::graphics::ui::c_ui::queue_callback(
        [mx, my, token](lua_State* L)
        {
            if (g_tool_selection_epoch.load(std::memory_order_relaxed) != token)
                return;
            const int top = lua_gettop(L);
            if (tool_load_script(L, 5, EmbeddedScripts::Get(EmbeddedScripts::Id::UiToolPick).c_str()))
            {
                lua_pushnumber(L, mx);
                lua_pushnumber(L, my);
                explorer_push_instance_state(L);
                if (lua_pcall(L, 3, 2, 0) == LUA_OK && lua_istable(L, -1))
                {
                    tool_overlay_state_t st;
                    tool_read_state(L, -1, st);
                    const bool picked = st.picked && lua_type(L, -2) == LUA_TUSERDATA;
                    if (picked)
                    {
                        tool_store_selected(L, -2);
                        tool_apply_highlight(L, -2);
                        std::lock_guard<std::mutex> lock(g_tool_pick_mutex);
                        g_tool_pick_full_name = st.full_name;
                        g_tool_pick_instance_id = st.instance_id;
                        ++g_tool_pick_serial;
                    }
                    else
                    {
                        st.has_target = false;
                    }
                    tool_store_state(st);
                }
            }
            lua_settop(L, top);
        });
}

void explorer_launch_decompile_thread(std::string bytecode, std::string script_name, std::string tab_name,
                                      std::string key)
{
    std::thread(
        [bytecode = std::move(bytecode), script_name = std::move(script_name), tab_name = std::move(tab_name),
         key = std::move(key)]() mutable
        {
            const auto start = std::chrono::steady_clock::now();
            int status = 0;
            std::string source = Miscellaneous::Tovek::Request(bytecode, script_name, status);
            const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            explorer_script_result_t result;
            result.key = key;
            result.tab_name = tab_name;
            result.tick = GetTickCount64();
            if (status == 200)
            {
                char header[512];
                snprintf(header, sizeof(header), "-- Decompiled by Oreo in %.1fs\n-- Source: %s\n\n", elapsed,
                         script_name.c_str());
                result.source = std::string(header) + source;
            }
            else
            {
                std::string message = "Decompile failed";
                if (status > 0)
                    message += " (status " + std::to_string(status) + ")";
                message += ": " + source;
                result.error = message;
            }
            std::lock_guard<std::mutex> lock(g_explorer_script_mutex);
            g_explorer_script_results.push_back(std::move(result));
        })
        .detach();
}

void explorer_request_decompile(uint64_t generation, int node_id, std::string class_name, std::string tab_name,
                                std::string key, std::string script_path)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [generation, node_id, class_name = std::move(class_name), tab_name = std::move(tab_name), key = std::move(key),
         script_path = std::move(script_path)](lua_State* L)
        {
            const int top = lua_gettop(L);
            auto finish_error = [&](const std::string& message)
            {
                explorer_script_result_t result;
                result.key = key;
                result.error = message;
                result.tick = GetTickCount64();
                std::lock_guard<std::mutex> lock(g_explorer_script_mutex);
                g_explorer_script_results.push_back(std::move(result));
            };
            if (!explorer_push_ref(L, generation, node_id))
            {
                finish_error("Instance is no longer available");
                lua_settop(L, top);
                return;
            }

            if (explorer_is_script_container(class_name))
            {
                struct child_job_t
                {
                    std::string bytecode;
                    std::string full_name;
                    std::string name;
                };
                std::vector<child_job_t> jobs;
                lua_getfield(L, -1, "GetDescendants");
                if (lua_isfunction(L, -1))
                {
                    lua_pushvalue(L, -2);
                    const int status = lua_pcall(L, 1, 1, 0);
                    if (status == LUA_OK && lua_istable(L, -1))
                    {
                        const int table_idx = lua_gettop(L);
                        const int count = static_cast<int>(lua_objlen(L, table_idx));
                        for (int i = 1; i <= count && jobs.size() < 16; ++i)
                        {
                            lua_rawgeti(L, table_idx, i);
                            std::string cls;
                            lua_getfield(L, -1, "ClassName");
                            if (lua_isstring(L, -1))
                            {
                                size_t len = 0;
                                const char* str = lua_tolstring(L, -1, &len);
                                if (str)
                                    cls.assign(str, len);
                            }
                            lua_pop(L, 1);
                            if (!explorer_is_script_class(cls))
                            {
                                lua_pop(L, 1);
                                continue;
                            }
                            void** ud = static_cast<void**>(lua_touserdata(L, -1));
                            const uintptr_t ptr = (ud && *ud) ? reinterpret_cast<uintptr_t>(*ud) : 0;
                            std::string bytecode;
                            bool read = false;
                            if (ptr)
                            {
                                try
                                {
                                    read = Script::FetchBytecode(ptr, cls == "ModuleScript", bytecode);
                                }
                                catch (...)
                                {
                                    read = false;
                                }
                            }
                            std::string full_name;
                            std::string name;
                            lua_getfield(L, -1, "Name");
                            if (lua_isstring(L, -1))
                            {
                                size_t len = 0;
                                const char* str = lua_tolstring(L, -1, &len);
                                if (str)
                                    name.assign(str, len);
                            }
                            lua_pop(L, 1);
                            lua_getfield(L, -1, "GetFullName");
                            if (lua_isfunction(L, -1))
                            {
                                lua_pushvalue(L, -2);
                                if (lua_pcall(L, 1, 1, 0) == LUA_OK && lua_isstring(L, -1))
                                {
                                    size_t len = 0;
                                    const char* str = lua_tolstring(L, -1, &len);
                                    if (str)
                                        full_name.assign(str, len);
                                }
                                lua_pop(L, 1);
                            }
                            else
                            {
                                lua_pop(L, 1);
                            }
                            lua_pop(L, 1);
                            if (read && !bytecode.empty())
                            {
                                if (name.empty())
                                    name = cls;
                                if (full_name.empty())
                                    full_name = script_path + "." + name;
                                child_job_t job;
                                job.bytecode = std::move(bytecode);
                                job.full_name = std::move(full_name);
                                job.name = std::move(name);
                                jobs.push_back(std::move(job));
                            }
                        }
                        lua_pop(L, 1);
                    }
                    else
                    {
                        lua_pop(L, 1);
                    }
                }
                else
                {
                    lua_pop(L, 1);
                }
                lua_settop(L, top);
                if (jobs.empty())
                {
                    finish_error("No scripts found inside " + script_path);
                    return;
                }
                for (auto& job : jobs)
                {
                    std::string child_key = job.full_name;
                    std::string child_script = job.full_name;
                    std::string child_tab = job.name + ".lua";
                    explorer_launch_decompile_thread(std::move(job.bytecode), std::move(child_script),
                                                     std::move(child_tab), std::move(child_key));
                }
                explorer_script_result_t cleanup;
                cleanup.key = key;
                cleanup.cleanup_only = true;
                cleanup.tick = GetTickCount64();
                {
                    std::lock_guard<std::mutex> lock(g_explorer_script_mutex);
                    g_explorer_script_results.push_back(std::move(cleanup));
                }
                return;
            }

            void** userdata = static_cast<void**>(lua_touserdata(L, -1));
            if (!userdata || !*userdata)
            {
                finish_error("Invalid script instance");
                lua_settop(L, top);
                return;
            }
            const uintptr_t script = reinterpret_cast<uintptr_t>(*userdata);
            std::string bytecode;
            bool read = false;
            try
            {
                read = Script::FetchBytecode(script, class_name == "ModuleScript", bytecode);
            }
            catch (...)
            {
                read = false;
            }
            lua_settop(L, top);
            if (!read || bytecode.empty())
            {
                finish_error("Could not read script bytecode");
                return;
            }
            explorer_launch_decompile_thread(std::move(bytecode), std::move(script_path), std::move(tab_name),
                                             std::move(key));
        });
}

ImU32 tree_class_color(const std::string& cls)
{
    auto has = [&](const char* needle) { return cls.find(needle) != std::string::npos; };
    if (cls == "DataModel")
        return IM_COL32(224, 226, 232, 255);
    if (cls == "Workspace")
        return IM_COL32(96, 181, 255, 255);
    if (cls == "Players" || cls == "Humanoid")
        return IM_COL32(255, 205, 60, 255);
    if (cls == "Lighting" || cls == "Sky" || cls == "SunRaysEffect")
        return IM_COL32(255, 196, 64, 255);
    if (cls == "SoundService" || cls == "Sound")
        return IM_COL32(123, 160, 255, 255);
    if (cls == "TextChatService" || has("Chat"))
        return IM_COL32(110, 220, 150, 255);
    if (cls == "Teams")
        return IM_COL32(255, 150, 180, 255);
    if (cls == "ServerScriptService")
        return IM_COL32(88, 214, 140, 255);
    if (has("Script"))
        return IM_COL32(248, 109, 124, 255);
    if (has("Gui") || has("Frame") || has("Button") || has("Label") || has("TextBox") || has("Image") || has("Screen"))
        return IM_COL32(173, 241, 149, 255);
    if (has("Value") || has("Number") || has("String"))
        return IM_COL32(201, 184, 255, 255);
    if (has("Part") || has("Mesh") || has("Wedge") || has("Union") || has("Spawn"))
        return IM_COL32(255, 198, 0, 255);
    if (has("Service") || has("Storage") || has("Provider") || cls == "Workspace" || cls == "Players" ||
        cls == "Teams" || cls == "Lighting" || cls == "Camera" || cls == "Folder" || cls == "Model" ||
        cls == "Terrain" || cls == "ReplicatedFirst" || cls == "StarterGui" || cls == "StarterPack")
        return IM_COL32(132, 214, 247, 255);
    return IM_COL32(180, 186, 200, 255);
}

// Explorer row icons come from the Roblox class-icon atlas (one cell per
// ClassName); classes the pack does not cover fall back by category, then Unknown.
void draw_tree_icon(ImDrawList* dl, ImVec2 center, float size, const std::string& cls, float scale)
{
    using namespace module::core::graphics::ui;
    (void)scale;
    void* atlas = c_ui::explorer_icon_atlas;
    const char* key = cls.c_str();
    int idx = roblox_icon_index(key);
    if (idx < 0 && cls.find("Script") != std::string::npos)
        idx = roblox_icon_index("Script");
    if (idx < 0 && cls.find("Part") != std::string::npos)
        idx = roblox_icon_index("Part");
    if (idx < 0 && cls.find("Gui") != std::string::npos)
        idx = roblox_icon_index("Frame");
    if (idx < 0)
        idx = roblox_icon_index("Instance");
    if (atlas && idx >= 0)
    {
        const float hw = size * 0.5f;
        const float u0 = static_cast<float>((idx % roblox_icon_cols) * roblox_icon_cell) /
                         static_cast<float>(roblox_icon_atlas_width);
        const float v0 = static_cast<float>((idx / roblox_icon_cols) * roblox_icon_cell) /
                         static_cast<float>(roblox_icon_atlas_height);
        const float u1 = u0 + static_cast<float>(roblox_icon_cell) / static_cast<float>(roblox_icon_atlas_width);
        const float v1 = v0 + static_cast<float>(roblox_icon_cell) / static_cast<float>(roblox_icon_atlas_height);
        dl->AddImage(reinterpret_cast<ImTextureID>(atlas), ImVec2(center.x - hw, center.y - hw),
                     ImVec2(center.x + hw, center.y + hw), ImVec2(u0, v0), ImVec2(u1, v1));
        return;
    }
    dl->AddCircleFilled(center, size * 0.3f, tree_class_color(cls));
}

std::string tree_format_count(size_t count)
{
    if (count >= 1000000)
        return std::to_string(count / 1000000) + "." + std::to_string((count / 100000) % 10) + "m";
    if (count >= 1000)
        return std::to_string(count / 1000) + "." + std::to_string((count / 100) % 10) + "k";
    return std::to_string(count);
}

bool tree_matches_filter(const tree_node_t& node, const char* filter)
{
    return contains_icase(node.name, filter) || contains_icase(node.class_name, filter);
}
ImFont* explorer_title_font()
{
    auto& fonts = ImGui::GetIO().Fonts->Fonts;
    if (fonts.Size > 4 && fonts[4])
        return fonts[4];
    if (fonts.Size > 2 && fonts[2])
        return fonts[2];
    return ImGui::GetFont();
}

ImFont* explorer_body_font()
{
    auto& fonts = ImGui::GetIO().Fonts->Fonts;
    if (fonts.Size > 5 && fonts[5])
        return fonts[5];
    return ImGui::GetFont();
}

ImFont* explorer_window_mono_font()
{
    auto& fonts = ImGui::GetIO().Fonts->Fonts;
    if (fonts.Size > 6 && fonts[6])
        return fonts[6];
    if (fonts.Size > 1 && fonts[1])
        return fonts[1];
    return ImGui::GetFont();
}

float tool_dist_point_segment(ImVec2 p, ImVec2 a, ImVec2 b)
{
    const float abx = b.x - a.x;
    const float aby = b.y - a.y;
    const float len2 = abx * abx + aby * aby;
    if (len2 <= 0.0001f)
    {
        const float dx = p.x - a.x;
        const float dy = p.y - a.y;
        return std::sqrt(dx * dx + dy * dy);
    }
    float t = ((p.x - a.x) * abx + (p.y - a.y) * aby) / len2;
    t = ImClamp(t, 0.0f, 1.0f);
    const float cx = a.x + abx * t;
    const float cy = a.y + aby * t;
    const float dx = p.x - cx;
    const float dy = p.y - cy;
    return std::sqrt(dx * dx + dy * dy);
}

int tree_find_by_instance_id(const tree_snapshot_t& snapshot, uint64_t instance_id)
{
    if (!snapshot.valid || instance_id == 0)
        return -1;
    for (int i = 0; i < static_cast<int>(snapshot.nodes.size()); ++i)
        if (snapshot.nodes[i].instance_id == instance_id)
            return i;
    return -1;
}

int tree_find_by_full_name(const tree_snapshot_t& snapshot, const std::string& full_name)
{
    if (!snapshot.valid || full_name.empty())
        return -1;
    std::vector<int> chain;
    std::string path;
    for (int i = 1; i < static_cast<int>(snapshot.nodes.size()); ++i)
    {
        chain.clear();
        int cur = i;
        while (cur > 0 && cur < static_cast<int>(snapshot.nodes.size()))
        {
            chain.push_back(cur);
            cur = snapshot.nodes[cur].parent;
        }
        std::reverse(chain.begin(), chain.end());
        path.clear();
        for (size_t n = 0; n < chain.size(); ++n)
        {
            if (n > 0)
                path.push_back('.');
            path += snapshot.nodes[chain[n]].name;
        }
        if (path == full_name)
            return i;
    }
    return -1;
}

void draw_tool_icon(ImDrawList* dl, int tool, ImVec2 c, float s, ImU32 col)
{
    using namespace module::core::graphics::ui;
    const int id = tool == 0 ? ICON_CURSOR : (tool == 1 ? ICON_MOVE : (tool == 2 ? ICON_ROTATE : ICON_SCALE));
    draw_solar_icon(dl, id, c, s, col);
}

bool explorer_tool_button(const char* id, const char* label, int icon_tool, bool active, float scale)
{
    using namespace ImGui;
    ImDrawList* dl = GetWindowDrawList();
    const ImVec2 p = GetCursorScreenPos();
    const float icon_sz = 17.0f * scale;
    const float pad = 11.0f * scale;
    const float gap = 7.0f * scale;
    const float h = 30.0f * scale;
    const ImVec2 ts = CalcTextSize(label);
    const float w = pad * 2.0f + icon_sz + gap + ts.x;
    const bool clicked = InvisibleButton(id, ImVec2(w, h));
    const bool hovered = IsItemHovered();
    const float t = smooth_value(id, hovered ? 1.0f : 0.0f, 20.0f);
    const float round = 8.0f * scale;
    if (active)
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), kBgActive, round);
        dl->AddRect(p, ImVec2(p.x + w, p.y + h), kBorderStrong, round);
    }
    else if (t > 0.01f)
    {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), IM_COL32(255, 255, 255, static_cast<int>(10 * t)), round);
    }
    const ImU32 fg = active ? kTextPrimary : mix_color(kTextSecondary, kTextPrimary, t);
    draw_tool_icon(dl, icon_tool, ImVec2(p.x + pad + icon_sz * 0.5f, p.y + h * 0.5f), icon_sz, fg);
    dl->AddText(ImVec2(p.x + pad + icon_sz + gap, p.y + (h - ts.y) * 0.5f), fg, label);
    return clicked;
}

float draw_window_header(const char* drag_id, const std::string& title, const std::string& subtitle,
                         const std::string& icon_class, bool lua_icon, float scale, bool* out_close)
{
    using namespace ImGui;
    ImDrawList* dl = GetWindowDrawList();
    const ImVec2 wp = GetWindowPos();
    const ImVec2 ws = GetWindowSize();
    const float h = 52.0f * scale;
    const float round = 12.0f * scale;
    dl->AddRectFilled(wp, ImVec2(wp.x + ws.x, wp.y + h), IM_COL32(24, 24, 29, 255), round, ImDrawFlags_RoundCornersTop);
    dl->AddRectFilledMultiColor(ImVec2(wp.x + round, wp.y + 1.0f), ImVec2(wp.x + ws.x - round, wp.y + 2.0f),
                                IM_COL32(255, 255, 255, 0), IM_COL32(255, 255, 255, 26), IM_COL32(255, 255, 255, 26),
                                IM_COL32(255, 255, 255, 0));
    dl->AddLine(ImVec2(wp.x, wp.y + h - 0.5f), ImVec2(wp.x + ws.x, wp.y + h - 0.5f), kBorder, 1.0f);

    const float close_sz = 28.0f * scale;
    const float close_pad = 10.0f * scale;
    SetCursorScreenPos(wp);
    InvisibleButton(drag_id, ImVec2(ImMax(20.0f * scale, ws.x - (close_sz + close_pad * 2.0f)), h));
    if (IsItemActive() && IsMouseDragging(ImGuiMouseButton_Left))
    {
        const ImVec2 delta = GetIO().MouseDelta;
        ImVec2 pos = GetWindowPos();
        pos.x += delta.x;
        pos.y += delta.y;
        const ImGuiViewport* vp = GetMainViewport();
        pos.x = ImClamp(pos.x, vp->WorkPos.x - ws.x + 90.0f * scale, vp->WorkPos.x + vp->WorkSize.x - 90.0f * scale);
        pos.y = ImClamp(pos.y, vp->WorkPos.y, vp->WorkPos.y + vp->WorkSize.y - 44.0f * scale);
        SetWindowPos(pos);
    }

    const ImVec2 icon_c(ImVec2(wp.x + 25.0f * scale, wp.y + h * 0.5f));
    if (lua_icon)
        draw_lua_logo(dl, icon_c, 8.5f * scale, kTextPrimary);
    else
        draw_tree_icon(dl, icon_c, 24.0f * scale, icon_class, scale);

    ImFont* title_font = explorer_title_font();
    const float title_sz = title_font->FontSize;
    const float tx = wp.x + 46.0f * scale;
    const float tr = wp.x + ws.x - (close_sz + close_pad * 2.0f);
    dl->PushClipRect(ImVec2(tx, wp.y + 1.0f * scale), ImVec2(tr, wp.y + h), true);
    dl->AddText(title_font, title_sz, ImVec2(tx, wp.y + 5.0f * scale), kTextPrimary, title.c_str());
    if (!subtitle.empty())
        dl->AddText(GetFont(), 14.0f * scale, ImVec2(tx, wp.y + 29.0f * scale), kTextMuted, subtitle.c_str());
    dl->PopClipRect();

    const ImVec2 cp(wp.x + ws.x - close_pad - close_sz, wp.y + (h - close_sz) * 0.5f);
    SetCursorScreenPos(cp);
    PushID("##floating_window_close");
    const bool close_clicked = InvisibleButton("##close_btn", ImVec2(close_sz, close_sz));
    const bool close_hovered = IsItemHovered();
    PopID();
    if (close_hovered)
    {
        dl->AddRectFilled(cp, ImVec2(cp.x + close_sz, cp.y + close_sz), IM_COL32(146, 52, 52, 210), 7.0f * scale);
        dl->AddRect(cp, ImVec2(cp.x + close_sz, cp.y + close_sz), IM_COL32(230, 100, 100, 160), 7.0f * scale);
    }
    draw_vec_icon(dl, vec_icon::close, ImVec2(cp.x + close_sz * 0.5f, cp.y + close_sz * 0.5f), 18.0f * scale,
                  close_hovered ? IM_COL32(255, 210, 210, 255) : kTextSecondary);
    if (out_close)
        *out_close = close_clicked;
    return h;
}

bool explorer_context_menu(const tree_node_t& node, float scale, std::string& selected_path, uint64_t generation,
                           int node_id)
{
    using namespace ImGui;
    const float pad = 8.0f * scale;
    const float item_w = 208.0f * scale;
    PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(pad, pad));
    PushStyleVar(ImGuiStyleVar_PopupRounding, 10.0f * scale);
    PushStyleVar(ImGuiStyleVar_PopupBorderSize, 1.0f);
    PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0.0f, 2.0f * scale));
    PushStyleColor(ImGuiCol_PopupBg, ImVec4(0.078f, 0.086f, 0.106f, 1.0f));
    PushStyleColor(ImGuiCol_Border, ImVec4(0.22f, 0.24f, 0.29f, 1.0f));
    PushStyleColor(ImGuiCol_Text, ImVec4(0.93f, 0.94f, 0.96f, 1.0f));
    bool open = BeginPopupContextItem("##explorer_row_ctx");
    if (open)
    {
        ImDrawList* dl = GetWindowDrawList();
        ImFont* bold = GetIO().Fonts->Fonts.Size > 2 ? GetIO().Fonts->Fonts[2] : GetFont();
        const float head_h = 42.0f * scale;
        ImVec2 p = GetCursorScreenPos();
        dl->PushClipRect(ImVec2(p.x, p.y), ImVec2(p.x + item_w, p.y + head_h), true);
        dl->AddText(bold, 14.5f * scale, ImVec2(p.x + 4.0f * scale, p.y + 2.0f * scale), kTextPrimary,
                    node.name.c_str());
        dl->AddText(GetFont(), 13.5f * scale, ImVec2(p.x + 4.0f * scale, p.y + 21.0f * scale), kTextMuted,
                    node.class_name.c_str());
        dl->PopClipRect();
        Dummy(ImVec2(item_w, head_h));
        p = GetCursorScreenPos();
        dl->AddLine(ImVec2(p.x + 2.0f * scale, p.y + 2.0f * scale),
                    ImVec2(p.x + item_w - 2.0f * scale, p.y + 2.0f * scale), IM_COL32(255, 255, 255, 22), 1.0f);
        Dummy(ImVec2(item_w, 7.0f * scale));

        auto item = [&](const char* id, const char* label, vec_icon icon, bool danger = false) -> bool
        {
            const float h = 30.0f * scale;
            ImVec2 ip = GetCursorScreenPos();
            const bool clicked = InvisibleButton(id, ImVec2(item_w, h));
            const bool hovered = IsItemHovered();
            if (hovered)
            {
                if (danger)
                {
                    dl->AddRectFilled(ip, ImVec2(ip.x + item_w, ip.y + h), IM_COL32(132, 42, 42, 165), 6.0f * scale);
                    dl->AddRect(ip, ImVec2(ip.x + item_w, ip.y + h), IM_COL32(215, 82, 82, 160), 6.0f * scale);
                }
                else
                {
                    dl->AddRectFilled(ip, ImVec2(ip.x + item_w, ip.y + h), IM_COL32(255, 255, 255, 16), 6.0f * scale);
                    dl->AddRect(ip, ImVec2(ip.x + item_w, ip.y + h), IM_COL32(255, 255, 255, 26), 6.0f * scale);
                }
            }
            const ImU32 tint = danger ? (hovered ? IM_COL32(255, 180, 180, 255) : IM_COL32(238, 112, 112, 255))
                                      : (hovered ? kTextPrimary : kTextSecondary);
            draw_vec_icon(dl, icon, ImVec2(ip.x + 16.0f * scale, ip.y + h * 0.5f), 12.0f * scale, tint);
            dl->AddText(ImVec2(ip.x + 32.0f * scale, ip.y + (h - GetFontSize()) * 0.5f), tint, label);
            return clicked;
        };

        if (item("##ctx_props", "Properties", vec_icon::settings))
        {
            selected_path = node.path;
            bool found = false;
            for (auto& win : g_property_windows)
                if (win.path == node.path)
                {
                    win.open = true;
                    win.focus = true;
                    win.lua_path = node.lua_path;
                    found = true;
                    break;
                }
            if (!found)
            {
                static int next_property_window_id = 1;
                g_property_windows.emplace_back(node.path, next_property_window_id++);
                g_property_windows.back().focus = true;
                g_property_windows.back().lua_path = node.lua_path;
            }
            g_property_window_count.store(static_cast<int>(g_property_windows.size()), std::memory_order_relaxed);
            CloseCurrentPopup();
        }
        if ((explorer_is_script_class(node.class_name) || explorer_is_script_container(node.class_name)) &&
            item("##ctx_decompile", "Decompile", vec_icon::browse))
        {
            selected_path = node.path;
            if (g_explorer_decompiling.insert(node.path).second)
            {
                const std::string tab_name = (node.name.empty() ? node.class_name : node.name) + ".lua";
                explorer_request_decompile(generation, node_id, node.class_name, tab_name, node.path, node.lua_path);
            }
            CloseCurrentPopup();
        }
        if (item("##ctx_copy_path", "Copy path", vec_icon::copy))
        {
            SetClipboardText(node.lua_path.c_str());
            CloseCurrentPopup();
        }
        if (item("##ctx_copy_name", "Copy name", vec_icon::copy))
        {
            SetClipboardText(node.name.c_str());
            CloseCurrentPopup();
        }
        if (item("##ctx_copy_class", "Copy class", vec_icon::copy))
        {
            SetClipboardText(node.class_name.c_str());
            CloseCurrentPopup();
        }
        if (node.parent >= 0)
        {
            ImVec2 sp = GetCursorScreenPos();
            dl->AddLine(ImVec2(sp.x + 2.0f * scale, sp.y + 3.0f * scale),
                        ImVec2(sp.x + item_w - 2.0f * scale, sp.y + 3.0f * scale), IM_COL32(255, 255, 255, 22), 1.0f);
            Dummy(ImVec2(item_w, 7.0f * scale));
            if (item("##ctx_delete", "Delete", vec_icon::close, true))
            {
                auto is_same_or_descendant = [&](const std::string& lua_path) -> bool
                {
                    if (lua_path == node.lua_path)
                        return true;
                    if (lua_path.size() <= node.lua_path.size() ||
                        lua_path.compare(0, node.lua_path.size(), node.lua_path) != 0)
                        return false;
                    const char sep = lua_path[node.lua_path.size()];
                    return sep == '.' || sep == '[';
                };
                for (size_t i = 0; i < g_property_windows.size();)
                {
                    if (is_same_or_descendant(g_property_windows[i].lua_path))
                    {
                        g_property_windows.erase(g_property_windows.begin() + static_cast<std::ptrdiff_t>(i));
                        continue;
                    }
                    ++i;
                }
                g_property_window_count.store(static_cast<int>(g_property_windows.size()), std::memory_order_relaxed);
                if (selected_path == node.path)
                    selected_path.clear();
                explorer_queue_delete(generation, node_id, node.name);
                CloseCurrentPopup();
            }
        }
        EndPopup();
    }
    PopStyleColor(3);
    PopStyleVar(4);
    return open;
}
} // namespace

bool module::core::graphics::ui::c_ui::has_persistent_overlay()
{
    const bool any_tool =
        g_editor_tool != editor_tool_t::none || g_external_tool_request.load(std::memory_order_acquire) != 4;
    return any_tool || g_property_window_count.load(std::memory_order_relaxed) > 0 ||
           g_script_window_count.load(std::memory_order_relaxed) > 0;
}

namespace
{
std::string external_lua_escape(const std::string& value)
{
    std::string out;
    out.reserve(value.size() + 8);
    for (const char c : value)
    {
        if (c == '\\' || c == '"')
        {
            out.push_back('\\');
            out.push_back(c);
        }
        else if (c == '\n')
            out += "\\n";
        else if (c == '\r')
            out += "\\r";
        else
            out.push_back(c);
    }
    return out;
}

void external_tool_select_path(const std::vector<std::string>& parts, const std::vector<int>& indices, uint64_t token)
{
    module::core::graphics::ui::c_ui::queue_callback(
        [parts, indices, token](lua_State* L)
        {
            if (g_tool_selection_epoch.load(std::memory_order_relaxed) != token)
                return;
            const int top = lua_gettop(L);
            std::string src = "local parts = {";
            for (const auto& p : parts)
            {
                src += "\"";
                src += external_lua_escape(p);
                src += "\",";
            }
            src += "}\nlocal indices = {";
            for (const int idx : indices)
                src += std::to_string(idx) + ",";
            src += "}\nlocal cur = game\n"
                   "for i, name in ipairs(parts) do\n"
                   "if not (cur == game and name == \"game\") then\n"
                   "local nxt = nil\n"
                   "local want = indices[i]\n"
                   "if want then local okk, kids = pcall(function() return cur:GetChildren() end); if okk and "
                   "type(kids) == \"table\" then local cand = kids[want + 1]; if cand and cand.Name == name then nxt = "
                   "cand end end end\n"
                   "if not nxt then nxt = cur:FindFirstChild(name) end\n"
                   "if not nxt and cur == game then local ok, svc = pcall(game.GetService, game, name); if ok then nxt "
                   "= svc end end\n"
                   "if not nxt then cur = nil; break end\n"
                   "cur = nxt\n"
                   "end\n"
                   "end\n"
                   "return cur";
            lua_getglobal(L, "loadstring");
            if (lua_isfunction(L, -1))
            {
                lua_pushlstring(L, src.data(), src.size());
                lua_pushstring(L, "oreo_external_select");
                if (lua_pcall(L, 2, 1, 0) == LUA_OK && lua_isfunction(L, -1))
                {
                    if (lua_pcall(L, 0, 1, 0) == LUA_OK && lua_type(L, -1) == LUA_TUSERDATA)
                    {
                        tool_store_selected(L, -1);
                        tool_apply_highlight(L, -1);
                    }
                    else
                    {
                        tool_clear_highlight(L);
                        lua_pushlightuserdata(L, &g_tool_selected_key);
                        lua_pushnil(L);
                        lua_settable(L, LUA_REGISTRYINDEX);
                    }
                }
            }
            lua_settop(L, top);
        });
}
} // namespace

void module::core::graphics::ui::ExternalToolSet(int tool, const std::vector<std::string>& path_parts,
                                                 const std::vector<int>& child_indices)
{
    if (tool < 0 || tool > 4)
        tool = 4;
    g_external_tool_request.store(tool, std::memory_order_release);
    g_editor_tool = static_cast<editor_tool_t>(tool);
    const bool has_path = tool != 4 && !path_parts.empty();
    {
        std::lock_guard<std::mutex> lock(g_external_selected_mutex);
        g_external_selected_full.clear();
        if (has_path)
        {
            for (size_t i = 0; i < path_parts.size(); ++i)
            {
                if (i > 0)
                    g_external_selected_full.push_back('.');
                g_external_selected_full += path_parts[i];
            }
        }
    }
    if (tool == 4)
    {
        tool_queue_clear_selection();
        return;
    }
    if (has_path)
    {
        const uint64_t token = g_tool_selection_epoch.fetch_add(1, std::memory_order_relaxed) + 1;
        {
            std::lock_guard<std::mutex> lock(g_tool_state_mutex);
            g_tool_state.has_target = false;
        }
        g_tool_select_pending.store(false, std::memory_order_relaxed);
        external_tool_select_path(path_parts, child_indices, token);
    }
}

module::core::graphics::ui::external_tool_state_t module::core::graphics::ui::ExternalToolGet()
{
    external_tool_state_t out;
    int tool = g_external_tool_request.load(std::memory_order_acquire);
    if (tool == 4)
        tool = static_cast<int>(g_editor_tool);
    out.tool = tool;
    {
        std::lock_guard<std::mutex> lock(g_tool_state_mutex);
        out.has_target = g_tool_state.has_target;
        out.on_screen = g_tool_state.on_screen;
    }
    {
        std::lock_guard<std::mutex> lock(g_tool_pick_mutex);
        out.pick_serial = g_tool_pick_serial;
        out.picked = g_tool_pick_serial != 0;
        out.picked_full_name = g_tool_pick_full_name;
    }
    {
        std::lock_guard<std::mutex> lock(g_external_selected_mutex);
        out.selected = g_external_selected_full;
    }
    return out;
}

bool module::core::graphics::ui::c_ui::floating_window_focused()
{
    ImGuiContext* ctx = ImGui::GetCurrentContext();
    if (!ctx || !ctx->NavWindow || !ctx->NavWindow->Name)
        return false;
    const char* name = ctx->NavWindow->Name;
    return std::strstr(name, "###oreo_property_") != nullptr || std::strstr(name, "###oreo_script_") != nullptr;
}

void module::core::graphics::ui::c_ui::draw()
{
    using namespace ImGui;

    // Wire Solar icons for toast notifications (draw_solar_icon is defined below).
    if (!notify_host::g_draw_icon)
    {
        notify_host::g_draw_icon = [](ImDrawList* dl, int icon, ImVec2 center, float size, ImU32 col)
        { draw_solar_icon(dl, icon, center, size, col); };
        notify_host::g_icon_info = ICON_INFO;
        notify_host::g_icon_success = ICON_CHECK;
        notify_host::g_icon_warn = ICON_WARN;
        notify_host::g_icon_error = ICON_X;
    }

    // The in-client UI is removed. Only the external-UI explorer tool overlay
    // is drawn here; notifications and Lua windows render independently.
    if (!has_persistent_overlay())
        return;

    const float scale = ui_dpi_scale_value();
    ImGuiViewport* viewport = GetMainViewport();

    // ---------- Studio-style world editing tools ----------
    {
        const ImVec2 mouse = GetMousePos();
        const bool ui_hovered = GetIO().WantCaptureMouse;
        const bool gizmo_active = g_editor_tool == editor_tool_t::move || g_editor_tool == editor_tool_t::rotate ||
                                  g_editor_tool == editor_tool_t::scale;
        const bool any_tool = g_editor_tool != editor_tool_t::none;
        if (gizmo_active && !g_tool_poll_pending.load(std::memory_order_acquire))
            tool_request_poll();

        tool_overlay_state_t st;
        {
            std::lock_guard<std::mutex> lock(g_tool_state_mutex);
            st = g_tool_state;
        }

        static bool dragging = false;
        static int drag_axis = -1;
        static ImVec2 last_mouse(0.0f, 0.0f);
        static float last_angle = 0.0f;
        static bool drag_moved = false;
        static bool pick_armed = false;
        static ImVec2 pick_start(0.0f, 0.0f);
        static int hover_axis = -1;
        static int hover_ring_axis = 0;

        const float handle_hit = 14.0f * scale;
        hover_axis = -1;
        hover_ring_axis = 0;
        if (gizmo_active && st.has_target && st.on_screen)
        {
            const ImVec2 center(st.sx, st.sy);
            if (g_editor_tool == editor_tool_t::rotate)
            {
                float best = 12.0f * scale;
                for (int a = 0; a < 3; ++a)
                {
                    for (int i = 0; i < 16; ++i)
                    {
                        const int j = (i + 1) % 16;
                        const ImVec2 p0(st.ring_x[a][i], st.ring_y[a][i]);
                        const ImVec2 p1(st.ring_x[a][j], st.ring_y[a][j]);
                        if ((p0.x == 0.0f && p0.y == 0.0f) || (p1.x == 0.0f && p1.y == 0.0f))
                            continue;
                        const float d = tool_dist_point_segment(mouse, p0, p1);
                        if (d < best)
                        {
                            best = d;
                            hover_ring_axis = a + 1;
                        }
                    }
                }
            }
            else
            {
                float best = handle_hit;
                for (int i = 0; i < 3; ++i)
                {
                    const ImVec2 tip(st.ax[i], st.ay[i]);
                    if (tip.x == 0.0f && tip.y == 0.0f)
                        continue;
                    const float d = tool_dist_point_segment(mouse, center, tip);
                    if (d < best)
                    {
                        best = d;
                        hover_axis = i + 1;
                    }
                }
                const float cdx = mouse.x - center.x;
                const float cdy = mouse.y - center.y;
                if (std::sqrt(cdx * cdx + cdy * cdy) <= 13.0f * scale)
                    hover_axis = 0;
            }
        }

        if (!any_tool)
        {
            dragging = false;
            drag_axis = -1;
            pick_armed = false;
        }
        else if (!gizmo_active)
        {
            dragging = false;
            drag_axis = -1;
            pick_armed = false;
            if (!ui_hovered && IsMouseClicked(ImGuiMouseButton_Left))
                tool_queue_pick(mouse.x, mouse.y);
        }
        else
        {
            const bool left_clicked = !ui_hovered && IsMouseClicked(ImGuiMouseButton_Left);
            const bool left_down = IsMouseDown(ImGuiMouseButton_Left);
            const bool left_released = IsMouseReleased(ImGuiMouseButton_Left);
            if (!dragging && !pick_armed && left_clicked)
            {
                const bool on_handle =
                    (g_editor_tool == editor_tool_t::rotate) ? (hover_ring_axis > 0) : (hover_axis >= 0);
                if (on_handle)
                {
                    dragging = true;
                    drag_moved = false;
                    last_mouse = mouse;
                    if (g_editor_tool == editor_tool_t::rotate)
                    {
                        drag_axis = hover_ring_axis;
                        last_angle = std::atan2(mouse.y - st.sy, mouse.x - st.sx);
                    }
                    else
                    {
                        drag_axis = hover_axis;
                    }
                }
                else
                {
                    pick_armed = true;
                    pick_start = mouse;
                }
            }
            if (dragging)
            {
                if (left_down)
                {
                    const float dx = mouse.x - last_mouse.x;
                    const float dy = mouse.y - last_mouse.y;
                    last_mouse = mouse;
                    if (std::fabs(dx) + std::fabs(dy) > 0.001f)
                    {
                        drag_moved = true;
                        if (g_editor_tool == editor_tool_t::rotate)
                        {
                            const float ang = std::atan2(mouse.y - st.sy, mouse.x - st.sx);
                            float delta = ang - last_angle;
                            while (delta > 3.14159265f)
                                delta -= 6.2831853f;
                            while (delta < -3.14159265f)
                                delta += 6.2831853f;
                            last_angle = ang;
                            if (std::fabs(delta) > 0.0001f && drag_axis >= 1 && drag_axis <= 3)
                                tool_queue_rotate(drag_axis, delta);
                        }
                        else if (drag_axis >= 1 && drag_axis <= 3)
                        {
                            const int ai = drag_axis - 1;
                            const float vx = st.ax[ai] - st.sx;
                            const float vy = st.ay[ai] - st.sy;
                            const float len = std::sqrt(vx * vx + vy * vy);
                            if (len > 4.0f * scale)
                            {
                                const float along_px = (dx * vx + dy * vy) / len;
                                const float world_delta = along_px * (st.world_len / len);
                                if (g_editor_tool == editor_tool_t::scale)
                                {
                                    const float factor = 1.0f + world_delta / ImMax(st.world_len, 0.25f);
                                    if (factor > 0.05f && factor < 20.0f)
                                        tool_queue_scale(drag_axis, factor);
                                }
                                else
                                {
                                    tool_queue_move_axis(drag_axis, world_delta);
                                }
                            }
                        }
                        else if (drag_axis == 0 && g_editor_tool == editor_tool_t::move)
                        {
                            tool_queue_move_plane(dx, dy);
                        }
                    }
                }
                if (left_released || !left_down)
                {
                    dragging = false;
                    drag_axis = -1;
                }
            }
            else if (pick_armed)
            {
                if (left_down)
                {
                    const float mdx = mouse.x - pick_start.x;
                    const float mdy = mouse.y - pick_start.y;
                    if (mdx * mdx + mdy * mdy > 16.0f)
                        pick_armed = false;
                }
                if (left_released)
                {
                    pick_armed = false;
                    tool_queue_pick(pick_start.x, pick_start.y);
                }
            }
        }

        if (gizmo_active && st.has_target && st.on_screen)
        {
            ImDrawList* fdl = GetForegroundDrawList(viewport);
            const ImVec2 center(st.sx, st.sy);
            if (g_editor_tool == editor_tool_t::rotate)
            {
                const ImU32 ring_colors[3] = {IM_COL32(255, 92, 92, 225), IM_COL32(102, 232, 128, 225),
                                              IM_COL32(108, 164, 255, 225)};
                for (int a = 0; a < 3; ++a)
                {
                    const bool hl = (dragging && drag_axis == a + 1) || (!dragging && hover_ring_axis == a + 1);
                    const ImU32 col = hl ? IM_COL32(255, 255, 255, 255) : ring_colors[a];
                    const float thickness = (hl ? 3.8f : 2.4f) * scale;
                    for (int i = 0; i < 16; ++i)
                    {
                        const int j = (i + 1) % 16;
                        const ImVec2 p0(st.ring_x[a][i], st.ring_y[a][i]);
                        const ImVec2 p1(st.ring_x[a][j], st.ring_y[a][j]);
                        if ((p0.x == 0.0f && p0.y == 0.0f) || (p1.x == 0.0f && p1.y == 0.0f))
                            continue;
                        fdl->AddLine(p0, p1, col, thickness);
                    }
                }
                fdl->AddCircleFilled(center, 4.5f * scale, IM_COL32(235, 238, 250, 230));
                fdl->AddCircle(center, 7.5f * scale, IM_COL32(18, 18, 22, 220), 0, 1.6f * scale);
            }
            else
            {
                const ImU32 axis_colors[3] = {IM_COL32(255, 92, 92, 235), IM_COL32(102, 232, 128, 235),
                                              IM_COL32(108, 164, 255, 235)};
                for (int i = 0; i < 3; ++i)
                {
                    const ImVec2 tip(st.ax[i], st.ay[i]);
                    const float dx = tip.x - center.x;
                    const float dy = tip.y - center.y;
                    const float len = std::sqrt(dx * dx + dy * dy);
                    if (len < 3.0f * scale)
                        continue;
                    const bool hl = (dragging && drag_axis == i + 1) || (!dragging && hover_axis == i + 1);
                    ImU32 col = hl ? IM_COL32(255, 255, 255, 255) : axis_colors[i];
                    fdl->AddLine(center, tip, col, (hl ? 4.2f : 3.0f) * scale);
                    const ImVec2 dir(dx / len, dy / len);
                    const ImVec2 perp(-dir.y, dir.x);
                    if (g_editor_tool == editor_tool_t::scale)
                    {
                        const float hs = (hl ? 6.5f : 5.0f) * scale;
                        fdl->AddRectFilled(ImVec2(tip.x - hs, tip.y - hs), ImVec2(tip.x + hs, tip.y + hs), col,
                                           2.0f * scale);
                        fdl->AddRect(ImVec2(tip.x - hs, tip.y - hs), ImVec2(tip.x + hs, tip.y + hs),
                                     IM_COL32(18, 18, 22, 230), 2.0f * scale, 0, 1.2f * scale);
                    }
                    else
                    {
                        const float ah = (hl ? 11.0f : 9.0f) * scale;
                        const ImVec2 tip_end(tip.x + dir.x * ah, tip.y + dir.y * ah);
                        const ImVec2 base(tip.x - dir.x * 1.5f * scale, tip.y - dir.y * 1.5f * scale);
                        const ImVec2 b1(base.x + perp.x * 5.0f * scale, base.y + perp.y * 5.0f * scale);
                        const ImVec2 b2(base.x - perp.x * 5.0f * scale, base.y - perp.y * 5.0f * scale);
                        fdl->AddTriangleFilled(tip_end, b1, b2, col);
                    }
                    const char* axis_label = i == 0 ? "X" : (i == 1 ? "Y" : "Z");
                    fdl->AddText(ImVec2(tip.x + 7.0f * scale, tip.y - 7.0f * scale), col, axis_label);
                }
                const bool center_hl = (dragging && drag_axis == 0) || (!dragging && hover_axis == 0);
                fdl->AddCircleFilled(center, (center_hl ? 6.0f : 4.8f) * scale,
                                     center_hl ? IM_COL32(255, 255, 255, 240) : IM_COL32(225, 228, 242, 200));
                fdl->AddCircle(center, (center_hl ? 8.5f : 7.2f) * scale, IM_COL32(18, 18, 22, 225), 0, 1.6f * scale);
            }
        }
    }
}
