#include "geo_com_winrt.h"
#include "hook_config.h"
#include "iat_hook.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <locationapi.h>
#include <activation.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.foundation.h>
#include <windows.devices.geolocation.h>

#include <atomic>
#include <cstring>
#include <cwchar>
#include <initializer_list>
#include <new>
#include <vector>

namespace {

namespace WDG = ABI::Windows::Devices::Geolocation;
namespace WF = ABI::Windows::Foundation;
namespace WFC = ABI::Windows::Foundation::Collections;

const wchar_t kGeolocatorClass[] = L"Windows.Devices.Geolocation.Geolocator";
const CLSID kLocationClsid = {0xE5B8E079, 0xEE6D, 0x4E33, {0xA4, 0x38, 0xC8, 0x7F, 0x2E, 0x95, 0x92, 0x54}};

using PositionChangedHandler = WF::ITypedEventHandler<WDG::Geolocator*, WDG::PositionChangedEventArgs*>;
using StatusChangedHandler = WF::ITypedEventHandler<WDG::Geolocator*, WDG::StatusChangedEventArgs*>;
using GeopositionOperation = WF::IAsyncOperation<WDG::Geoposition*>;
using GeopositionCompletedHandler = WF::IAsyncOperationCompletedHandler<WDG::Geoposition*>;
using AccessOperation = WF::IAsyncOperation<WDG::GeolocationAccessStatus>;
using AccessCompletedHandler = WF::IAsyncOperationCompletedHandler<WDG::GeolocationAccessStatus>;

using CoCreateInstanceFn = HRESULT (WINAPI*)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
using CoCreateInstanceExFn = HRESULT (WINAPI*)(REFCLSID, LPUNKNOWN, DWORD, COSERVERINFO*, DWORD, MULTI_QI*);
using RoGetActivationFactoryFn = HRESULT (WINAPI*)(HSTRING, REFIID, void**);
using RoActivateInstanceFn = HRESULT (WINAPI*)(HSTRING, IInspectable**);

void* g_coCreateInstance = nullptr;
void* g_coCreateInstanceEx = nullptr;
void* g_roGetActivationFactory = nullptr;
void* g_roActivateInstance = nullptr;

template <typename T>
HRESULT CreateObject(REFIID riid, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    T* object = new (std::nothrow) T();
    if (!object) return E_OUTOFMEMORY;
    HRESULT hr = object->QueryInterface(riid, out);
    object->Release();
    return hr;
}

HRESULT CopyIids(std::initializer_list<IID> ids, ULONG* iidCount, IID** iids) {
    if (!iidCount || !iids) return E_POINTER;
    const ULONG count = static_cast<ULONG>(ids.size());
    *iidCount = count;
    *iids = nullptr;
    if (!count) return S_OK;
    IID* buffer = static_cast<IID*>(CoTaskMemAlloc(sizeof(IID) * count));
    if (!buffer) {
        *iidCount = 0;
        return E_OUTOFMEMORY;
    }
    ULONG index = 0;
    for (const IID& id : ids) buffer[index++] = id;
    *iids = buffer;
    return S_OK;
}

HRESULT SetRuntimeClassName(const wchar_t* name, HSTRING* className) {
    if (!className) return E_POINTER;
    *className = nullptr;
    return WindowsCreateString(name, static_cast<UINT32>(wcslen(name)), className);
}

HRESULT ReturnTrustLevel(TrustLevel* trustLevel) {
    if (!trustLevel) return E_POINTER;
    *trustLevel = BaseTrust;
    return S_OK;
}

INT64 CurrentFileTime() {
    FILETIME fileTime{};
    GetSystemTimeAsFileTime(&fileTime);
    ULARGE_INTEGER value{};
    value.LowPart = fileTime.dwLowDateTime;
    value.HighPart = fileTime.dwHighDateTime;
    return static_cast<INT64>(value.QuadPart);
}

template <typename T>
class FakeReference final : public WF::IReference<T> {
public:
    explicit FakeReference(const T& value) : m_value(value) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(IInspectable)) ||
            IsEqualIID(riid, __uuidof(WF::IReference<T>))) {
            *ppvObject = static_cast<WF::IReference<T>*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable), __uuidof(WF::IReference<T>)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        if (!className) return E_POINTER;
        *className = nullptr;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE get_Value(T* value) override {
        if (!value) return E_POINTER;
        *value = m_value;
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
    T m_value;
};

class FakeLatLongReport final : public ILatLongReport {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(ILocationReport)) ||
            IsEqualIID(riid, __uuidof(ILatLongReport))) {
            *ppvObject = static_cast<ILatLongReport*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetSensorID(SENSOR_ID* pSensorID) override {
        if (!pSensorID) return E_POINTER;
        ZeroMemory(pSensorID, sizeof(*pSensorID));
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetTimestamp(SYSTEMTIME* pCreationTime) override {
        if (!pCreationTime) return E_POINTER;
        GetSystemTime(pCreationTime);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetValue(REFPROPERTYKEY, PROPVARIANT* pValue) override {
        if (!pValue) return E_POINTER;
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetLatitude(DOUBLE* pLatitude) override {
        if (!pLatitude) return E_POINTER;
        *pLatitude = GetEnvaraPrivacyConfig().latitude;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetLongitude(DOUBLE* pLongitude) override {
        if (!pLongitude) return E_POINTER;
        *pLongitude = GetEnvaraPrivacyConfig().longitude;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetErrorRadius(DOUBLE* pErrorRadius) override {
        if (!pErrorRadius) return E_POINTER;
        *pErrorRadius = GetEnvaraPrivacyConfig().accuracyMeters;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetAltitude(DOUBLE* pAltitude) override {
        if (!pAltitude) return E_POINTER;
        *pAltitude = 0.0;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetAltitudeError(DOUBLE* pAltitudeError) override {
        if (!pAltitudeError) return E_POINTER;
        return E_NOTIMPL;
    }

private:
    std::atomic<ULONG> m_ref{1};
};

class FakeGeoposition;

class FakeAsyncGeopositionOp final : public GeopositionOperation, public WF::IAsyncInfo {
public:
    FakeAsyncGeopositionOp() : m_id(s_nextId.fetch_add(1)) {}

    ~FakeAsyncGeopositionOp() {
        if (m_completed) m_completed->Release();
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IInspectable))) {
            *ppvObject = static_cast<IInspectable*>(static_cast<GeopositionOperation*>(this));
        } else if (IsEqualIID(riid, __uuidof(WF::IAsyncInfo))) {
            *ppvObject = static_cast<WF::IAsyncInfo*>(this);
        } else if (IsEqualIID(riid, __uuidof(GeopositionOperation))) {
            *ppvObject = static_cast<GeopositionOperation*>(this);
        } else {
            *ppvObject = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable), __uuidof(WF::IAsyncInfo), __uuidof(GeopositionOperation)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(L"Windows.Foundation.IAsyncOperation`1<Windows.Devices.Geolocation.Geoposition>", className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE put_Completed(GeopositionCompletedHandler* handler) override {
        if (handler) handler->AddRef();
        GeopositionCompletedHandler* previous = nullptr;
        AcquireSRWLockExclusive(&m_lock);
        previous = m_completed;
        m_completed = handler;
        ReleaseSRWLockExclusive(&m_lock);
        if (previous) previous->Release();
        if (handler) {
            AddRef();
            handler->Invoke(static_cast<GeopositionOperation*>(this), WF::AsyncStatus::Completed);
            Release();
            handler->Release();
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Completed(GeopositionCompletedHandler** handler) override {
        if (!handler) return E_POINTER;
        AcquireSRWLockShared(&m_lock);
        *handler = m_completed;
        if (*handler) (*handler)->AddRef();
        ReleaseSRWLockShared(&m_lock);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetResults(WDG::IGeoposition** result) override;

    HRESULT STDMETHODCALLTYPE get_Id(UINT32* id) override {
        if (!id) return E_POINTER;
        *id = m_id;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Status(WF::AsyncStatus* status) override {
        if (!status) return E_POINTER;
        *status = WF::AsyncStatus::Completed;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_ErrorCode(HRESULT* errorCode) override {
        if (!errorCode) return E_POINTER;
        *errorCode = S_OK;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Cancel() override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Close() override {
        return S_OK;
    }

private:
    static std::atomic<UINT32> s_nextId;
    std::atomic<ULONG> m_ref{1};
    SRWLOCK m_lock{};
    UINT32 m_id;
    GeopositionCompletedHandler* m_completed = nullptr;
};

std::atomic<UINT32> FakeAsyncGeopositionOp::s_nextId{1};

class FakeAsyncAccessOp final : public AccessOperation, public WF::IAsyncInfo {
public:
    FakeAsyncAccessOp() : m_id(s_nextId.fetch_add(1)) {}

    ~FakeAsyncAccessOp() {
        if (m_completed) m_completed->Release();
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IInspectable))) {
            *ppvObject = static_cast<IInspectable*>(static_cast<AccessOperation*>(this));
        } else if (IsEqualIID(riid, __uuidof(WF::IAsyncInfo))) {
            *ppvObject = static_cast<WF::IAsyncInfo*>(this);
        } else if (IsEqualIID(riid, __uuidof(AccessOperation))) {
            *ppvObject = static_cast<AccessOperation*>(this);
        } else {
            *ppvObject = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable), __uuidof(WF::IAsyncInfo), __uuidof(AccessOperation)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(L"Windows.Foundation.IAsyncOperation`1<Windows.Devices.Geolocation.GeolocationAccessStatus>", className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE put_Completed(AccessCompletedHandler* handler) override {
        if (handler) handler->AddRef();
        AccessCompletedHandler* previous = nullptr;
        AcquireSRWLockExclusive(&m_lock);
        previous = m_completed;
        m_completed = handler;
        ReleaseSRWLockExclusive(&m_lock);
        if (previous) previous->Release();
        if (handler) {
            AddRef();
            handler->Invoke(static_cast<AccessOperation*>(this), WF::AsyncStatus::Completed);
            Release();
            handler->Release();
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Completed(AccessCompletedHandler** handler) override {
        if (!handler) return E_POINTER;
        AcquireSRWLockShared(&m_lock);
        *handler = m_completed;
        if (*handler) (*handler)->AddRef();
        ReleaseSRWLockShared(&m_lock);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetResults(WDG::GeolocationAccessStatus* result) override {
        if (!result) return E_POINTER;
        *result = WDG::GeolocationAccessStatus_Allowed;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Id(UINT32* id) override {
        if (!id) return E_POINTER;
        *id = m_id;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Status(WF::AsyncStatus* status) override {
        if (!status) return E_POINTER;
        *status = WF::AsyncStatus::Completed;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_ErrorCode(HRESULT* errorCode) override {
        if (!errorCode) return E_POINTER;
        *errorCode = S_OK;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Cancel() override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Close() override {
        return S_OK;
    }

private:
    static std::atomic<UINT32> s_nextId;
    std::atomic<ULONG> m_ref{1};
    SRWLOCK m_lock{};
    UINT32 m_id;
    AccessCompletedHandler* m_completed = nullptr;
};

std::atomic<UINT32> FakeAsyncAccessOp::s_nextId{1};

class FakeLocation final : public ILocation {
public:
    FakeLocation() = default;

    ~FakeLocation() {
        if (m_events) m_events->Release();
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(ILocation))) {
            *ppvObject = static_cast<ILocation*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE RegisterForReport(ILocationEvents* pEvents, REFIID, DWORD dwRequestedReportInterval) override {
        if (pEvents) pEvents->AddRef();
        ILocationEvents* previous = nullptr;
        AcquireSRWLockExclusive(&m_lock);
        previous = m_events;
        m_events = pEvents;
        m_interval = dwRequestedReportInterval;
        ReleaseSRWLockExclusive(&m_lock);
        if (previous) previous->Release();

        if (pEvents) {
            FakeLatLongReport* report = new (std::nothrow) FakeLatLongReport();
            if (report) {
                pEvents->OnLocationChanged(__uuidof(ILatLongReport), static_cast<ILocationReport*>(report));
                report->Release();
            }
            pEvents->OnStatusChanged(__uuidof(ILatLongReport), REPORT_RUNNING);
            pEvents->Release();
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE UnregisterForReport(REFIID) override {
        ILocationEvents* previous = nullptr;
        AcquireSRWLockExclusive(&m_lock);
        previous = m_events;
        m_events = nullptr;
        ReleaseSRWLockExclusive(&m_lock);
        if (previous) previous->Release();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetReport(REFIID reportType, ILocationReport** ppLocationReport) override {
        if (!ppLocationReport) return E_POINTER;
        *ppLocationReport = nullptr;
        if (!IsEqualIID(reportType, __uuidof(ILatLongReport)) && !IsEqualIID(reportType, __uuidof(ILocationReport))) {
            return E_NOINTERFACE;
        }
        FakeLatLongReport* report = new (std::nothrow) FakeLatLongReport();
        if (!report) return E_OUTOFMEMORY;
        *ppLocationReport = static_cast<ILocationReport*>(report);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetReportStatus(REFIID, LOCATION_REPORT_STATUS* pStatus) override {
        if (!pStatus) return E_POINTER;
        *pStatus = REPORT_RUNNING;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetReportInterval(REFIID, DWORD* pMilliseconds) override {
        if (!pMilliseconds) return E_POINTER;
        *pMilliseconds = m_interval;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SetReportInterval(REFIID, DWORD millisecondsRequested) override {
        m_interval = millisecondsRequested;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetDesiredAccuracy(REFIID, LOCATION_DESIRED_ACCURACY* pDesiredAccuracy) override {
        if (!pDesiredAccuracy) return E_POINTER;
        *pDesiredAccuracy = m_desiredAccuracy;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SetDesiredAccuracy(REFIID, LOCATION_DESIRED_ACCURACY desiredAccuracy) override {
        m_desiredAccuracy = desiredAccuracy;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE RequestPermissions(HWND, IID*, ULONG, BOOL) override {
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
    SRWLOCK m_lock{};
    ILocationEvents* m_events = nullptr;
    DWORD m_interval = 1000;
    LOCATION_DESIRED_ACCURACY m_desiredAccuracy = LOCATION_DESIRED_ACCURACY_HIGH;
};

class FakeGeopoint final : public WDG::IGeopoint, public WDG::IGeoshape {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IInspectable))) {
            *ppvObject = static_cast<IInspectable*>(static_cast<WDG::IGeopoint*>(this));
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeopoint))) {
            *ppvObject = static_cast<WDG::IGeopoint*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeoshape))) {
            *ppvObject = static_cast<WDG::IGeoshape*>(this);
        } else {
            *ppvObject = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable), __uuidof(WDG::IGeopoint), __uuidof(WDG::IGeoshape)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(L"Windows.Devices.Geolocation.Geopoint", className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE get_Position(WDG::BasicGeoposition* value) override {
        if (!value) return E_POINTER;
        const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
        value->Latitude = config.latitude;
        value->Longitude = config.longitude;
        value->Altitude = 0.0;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_GeoshapeType(WDG::GeoshapeType* value) override {
        if (!value) return E_POINTER;
        *value = WDG::GeoshapeType_Geopoint;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_SpatialReferenceId(UINT32* value) override {
        if (!value) return E_POINTER;
        *value = 0;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_AltitudeReferenceSystem(WDG::AltitudeReferenceSystem* value) override {
        if (!value) return E_POINTER;
        *value = WDG::AltitudeReferenceSystem_Unspecified;
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
};

class FakeGeocoordinate final : public WDG::IGeocoordinate,
                                public WDG::IGeocoordinateWithPoint,
                                public WDG::IGeocoordinateWithPositionData,
                                public WDG::IGeocoordinateWithPositionSourceTimestamp {
public:
    FakeGeocoordinate() : m_timestamp(CurrentFileTime()) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IInspectable))) {
            *ppvObject = static_cast<IInspectable*>(static_cast<WDG::IGeocoordinate*>(this));
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeocoordinate))) {
            *ppvObject = static_cast<WDG::IGeocoordinate*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeocoordinateWithPoint))) {
            *ppvObject = static_cast<WDG::IGeocoordinateWithPoint*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeocoordinateWithPositionData))) {
            *ppvObject = static_cast<WDG::IGeocoordinateWithPositionData*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeocoordinateWithPositionSourceTimestamp))) {
            *ppvObject = static_cast<WDG::IGeocoordinateWithPositionSourceTimestamp*>(this);
        } else {
            *ppvObject = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable),
                         __uuidof(WDG::IGeocoordinate),
                         __uuidof(WDG::IGeocoordinateWithPoint),
                         __uuidof(WDG::IGeocoordinateWithPositionData),
                         __uuidof(WDG::IGeocoordinateWithPositionSourceTimestamp)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(L"Windows.Devices.Geolocation.Geocoordinate", className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE get_Latitude(DOUBLE* value) override {
        if (!value) return E_POINTER;
        *value = GetEnvaraPrivacyConfig().latitude;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Longitude(DOUBLE* value) override {
        if (!value) return E_POINTER;
        *value = GetEnvaraPrivacyConfig().longitude;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Altitude(WF::IReference<double>** value) override {
        if (!value) return E_POINTER;
        FakeReference<double>* altitude = new (std::nothrow) FakeReference<double>(0.0);
        if (!altitude) return E_OUTOFMEMORY;
        *value = static_cast<WF::IReference<double>*>(altitude);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Accuracy(DOUBLE* value) override {
        if (!value) return E_POINTER;
        *value = GetEnvaraPrivacyConfig().accuracyMeters;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_AltitudeAccuracy(WF::IReference<double>** value) override {
        if (!value) return E_POINTER;
        FakeReference<double>* accuracy = new (std::nothrow) FakeReference<double>(0.0);
        if (!accuracy) return E_OUTOFMEMORY;
        *value = static_cast<WF::IReference<double>*>(accuracy);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Heading(WF::IReference<double>** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Speed(WF::IReference<double>** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Timestamp(WF::DateTime* value) override {
        if (!value) return E_POINTER;
        value->UniversalTime = m_timestamp;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_Point(WDG::IGeopoint** value) override {
        if (!value) return E_POINTER;
        FakeGeopoint* point = new (std::nothrow) FakeGeopoint();
        if (!point) return E_OUTOFMEMORY;
        *value = static_cast<WDG::IGeopoint*>(point);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_PositionSource(WDG::PositionSource* pValue) override {
        if (!pValue) return E_POINTER;
        *pValue = WDG::PositionSource_IPAddress;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_SatelliteData(WDG::IGeocoordinateSatelliteData** ppValue) override {
        if (!ppValue) return E_POINTER;
        *ppValue = nullptr;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_PositionSourceTimestamp(WF::IReference<WF::DateTime>** value) override {
        if (!value) return E_POINTER;
        WF::DateTime timestamp{m_timestamp};
        FakeReference<WF::DateTime>* reference = new (std::nothrow) FakeReference<WF::DateTime>(timestamp);
        if (!reference) return E_OUTOFMEMORY;
        *value = static_cast<WF::IReference<WF::DateTime>*>(reference);
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
    INT64 m_timestamp;
};

class FakeGeoposition final : public WDG::IGeoposition {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(IInspectable)) ||
            IsEqualIID(riid, __uuidof(WDG::IGeoposition))) {
            *ppvObject = static_cast<WDG::IGeoposition*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable), __uuidof(WDG::IGeoposition)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(L"Windows.Devices.Geolocation.Geoposition", className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE get_Coordinate(WDG::IGeocoordinate** value) override {
        if (!value) return E_POINTER;
        FakeGeocoordinate* coordinate = new (std::nothrow) FakeGeocoordinate();
        if (!coordinate) return E_OUTOFMEMORY;
        *value = static_cast<WDG::IGeocoordinate*>(coordinate);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_CivicAddress(WDG::ICivicAddress** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
};

HRESULT STDMETHODCALLTYPE FakeAsyncGeopositionOp::GetResults(WDG::IGeoposition** result) {
    if (!result) return E_POINTER;
    *result = nullptr;
    FakeGeoposition* position = new (std::nothrow) FakeGeoposition();
    if (!position) return E_OUTOFMEMORY;
    *result = static_cast<WDG::IGeoposition*>(position);
    return S_OK;
}

class FakePositionChangedEventArgs final : public WDG::IPositionChangedEventArgs {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(IInspectable)) ||
            IsEqualIID(riid, __uuidof(WDG::IPositionChangedEventArgs))) {
            *ppvObject = static_cast<WDG::IPositionChangedEventArgs*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable), __uuidof(WDG::IPositionChangedEventArgs)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(L"Windows.Devices.Geolocation.PositionChangedEventArgs", className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE get_Position(WDG::IGeoposition** value) override {
        if (!value) return E_POINTER;
        FakeGeoposition* position = new (std::nothrow) FakeGeoposition();
        if (!position) return E_OUTOFMEMORY;
        *value = static_cast<WDG::IGeoposition*>(position);
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
};

class FakeStatusChangedEventArgs final : public WDG::IStatusChangedEventArgs {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(IInspectable)) ||
            IsEqualIID(riid, __uuidof(WDG::IStatusChangedEventArgs))) {
            *ppvObject = static_cast<WDG::IStatusChangedEventArgs*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable), __uuidof(WDG::IStatusChangedEventArgs)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(L"Windows.Devices.Geolocation.StatusChangedEventArgs", className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE get_Status(WDG::PositionStatus* value) override {
        if (!value) return E_POINTER;
        *value = WDG::PositionStatus_Ready;
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
};

struct PositionSubscription {
    EventRegistrationToken token;
    PositionChangedHandler* handler;
};

struct StatusSubscription {
    EventRegistrationToken token;
    StatusChangedHandler* handler;
};

struct PositionChangedWork {
    WDG::IGeolocator* sender;
    PositionChangedHandler* handler;
};

DWORD WINAPI FirePositionChanged(LPVOID parameter) {
    PositionChangedWork* work = static_cast<PositionChangedWork*>(parameter);
    FakePositionChangedEventArgs* args = new (std::nothrow) FakePositionChangedEventArgs();
    if (args) {
        work->handler->Invoke(work->sender, static_cast<WDG::IPositionChangedEventArgs*>(args));
        args->Release();
    }
    work->handler->Release();
    work->sender->Release();
    delete work;
    return 0;
}

class FakeGeolocator final : public WDG::IGeolocator,
                             public WDG::IGeolocator2,
                             public WDG::IGeolocatorWithScalarAccuracy {
public:
    FakeGeolocator() {
        const double accuracy = GetEnvaraPrivacyConfig().accuracyMeters;
        if (accuracy > 0.0 && accuracy < 4294967295.0) {
            m_desiredAccuracyMeters = static_cast<UINT32>(accuracy + 0.5);
        }
    }

    ~FakeGeolocator() {
        for (const PositionSubscription& entry : m_positionSubscriptions) entry.handler->Release();
        for (const StatusSubscription& entry : m_statusSubscriptions) entry.handler->Release();
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IInspectable))) {
            *ppvObject = static_cast<IInspectable*>(static_cast<WDG::IGeolocator*>(this));
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeolocator))) {
            *ppvObject = static_cast<WDG::IGeolocator*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeolocator2))) {
            *ppvObject = static_cast<WDG::IGeolocator2*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeolocatorWithScalarAccuracy))) {
            *ppvObject = static_cast<WDG::IGeolocatorWithScalarAccuracy*>(this);
        } else {
            *ppvObject = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable),
                         __uuidof(WDG::IGeolocator),
                         __uuidof(WDG::IGeolocator2),
                         __uuidof(WDG::IGeolocatorWithScalarAccuracy)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(kGeolocatorClass, className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE get_DesiredAccuracy(WDG::PositionAccuracy* value) override {
        if (!value) return E_POINTER;
        *value = m_desiredAccuracy;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE put_DesiredAccuracy(WDG::PositionAccuracy value) override {
        m_desiredAccuracy = value;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_MovementThreshold(DOUBLE* value) override {
        if (!value) return E_POINTER;
        *value = m_movementThreshold;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE put_MovementThreshold(DOUBLE value) override {
        m_movementThreshold = value;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_ReportInterval(UINT32* value) override {
        if (!value) return E_POINTER;
        *value = m_reportInterval;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE put_ReportInterval(UINT32 value) override {
        m_reportInterval = value;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_LocationStatus(WDG::PositionStatus* value) override {
        if (!value) return E_POINTER;
        *value = WDG::PositionStatus_Ready;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetGeopositionAsync(GeopositionOperation** value) override {
        return CreateGeopositionOperation(value);
    }

    HRESULT STDMETHODCALLTYPE GetGeopositionAsyncWithAgeAndTimeout(WF::TimeSpan, WF::TimeSpan, GeopositionOperation** value) override {
        return CreateGeopositionOperation(value);
    }

    HRESULT STDMETHODCALLTYPE add_PositionChanged(PositionChangedHandler* handler, EventRegistrationToken* token) override {
        if (!handler || !token) return E_POINTER;
        PositionChangedWork* work = new (std::nothrow) PositionChangedWork();
        if (!work) return E_OUTOFMEMORY;
        work->sender = static_cast<WDG::IGeolocator*>(this);
        work->sender->AddRef();
        work->handler = handler;
        work->handler->AddRef();

        AcquireSRWLockExclusive(&m_lock);
        token->value = ++m_nextToken;
        try {
            m_positionSubscriptions.push_back(PositionSubscription{*token, handler});
        } catch (...) {
            ReleaseSRWLockExclusive(&m_lock);
            work->handler->Release();
            work->sender->Release();
            delete work;
            return E_OUTOFMEMORY;
        }
        handler->AddRef();
        ReleaseSRWLockExclusive(&m_lock);

        if (!QueueUserWorkItem(FirePositionChanged, work, 0)) {
            DWORD error = GetLastError();
            remove_PositionChanged(*token);
            work->handler->Release();
            work->sender->Release();
            delete work;
            return HRESULT_FROM_WIN32(error);
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE remove_PositionChanged(EventRegistrationToken token) override {
        PositionChangedHandler* removed = nullptr;
        AcquireSRWLockExclusive(&m_lock);
        for (auto it = m_positionSubscriptions.begin(); it != m_positionSubscriptions.end(); ++it) {
            if (it->token.value == token.value) {
                removed = it->handler;
                m_positionSubscriptions.erase(it);
                break;
            }
        }
        ReleaseSRWLockExclusive(&m_lock);
        if (removed) removed->Release();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE add_StatusChanged(StatusChangedHandler* handler, EventRegistrationToken* token) override {
        if (!handler || !token) return E_POINTER;
        AcquireSRWLockExclusive(&m_lock);
        token->value = ++m_nextToken;
        try {
            m_statusSubscriptions.push_back(StatusSubscription{*token, handler});
        } catch (...) {
            ReleaseSRWLockExclusive(&m_lock);
            return E_OUTOFMEMORY;
        }
        handler->AddRef();
        ReleaseSRWLockExclusive(&m_lock);

        AddRef();
        FakeStatusChangedEventArgs* args = new (std::nothrow) FakeStatusChangedEventArgs();
        HRESULT hr = E_OUTOFMEMORY;
        if (args) {
            hr = handler->Invoke(static_cast<WDG::IGeolocator*>(this), static_cast<WDG::IStatusChangedEventArgs*>(args));
            args->Release();
        }
        Release();
        return hr;
    }

    HRESULT STDMETHODCALLTYPE remove_StatusChanged(EventRegistrationToken token) override {
        StatusChangedHandler* removed = nullptr;
        AcquireSRWLockExclusive(&m_lock);
        for (auto it = m_statusSubscriptions.begin(); it != m_statusSubscriptions.end(); ++it) {
            if (it->token.value == token.value) {
                removed = it->handler;
                m_statusSubscriptions.erase(it);
                break;
            }
        }
        ReleaseSRWLockExclusive(&m_lock);
        if (removed) removed->Release();
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE AllowFallbackToConsentlessPositions() override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_DesiredAccuracyInMeters(WF::IReference<UINT32>** value) override {
        if (!value) return E_POINTER;
        FakeReference<UINT32>* reference = new (std::nothrow) FakeReference<UINT32>(m_desiredAccuracyMeters);
        if (!reference) return E_OUTOFMEMORY;
        *value = static_cast<WF::IReference<UINT32>*>(reference);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE put_DesiredAccuracyInMeters(WF::IReference<UINT32>* value) override {
        if (!value) {
            m_desiredAccuracyMeters = 0;
            return S_OK;
        }
        UINT32 meters = 0;
        HRESULT hr = value->get_Value(&meters);
        if (FAILED(hr)) return hr;
        m_desiredAccuracyMeters = meters;
        return S_OK;
    }

private:
    HRESULT CreateGeopositionOperation(GeopositionOperation** value) {
        if (!value) return E_POINTER;
        FakeAsyncGeopositionOp* operation = new (std::nothrow) FakeAsyncGeopositionOp();
        if (!operation) return E_OUTOFMEMORY;
        *value = static_cast<GeopositionOperation*>(operation);
        return S_OK;
    }

    std::atomic<ULONG> m_ref{1};
    SRWLOCK m_lock{};
    LONGLONG m_nextToken = 0;
    std::vector<PositionSubscription> m_positionSubscriptions;
    std::vector<StatusSubscription> m_statusSubscriptions;
    WDG::PositionAccuracy m_desiredAccuracy = WDG::PositionAccuracy_High;
    DOUBLE m_movementThreshold = 0.0;
    UINT32 m_reportInterval = 1000;
    UINT32 m_desiredAccuracyMeters = 0;
};

class FakeGeolocatorFactory final : public ::IActivationFactory,
                                    public WDG::IGeolocatorStatics,
                                    public WDG::IGeolocatorStatics2 {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IInspectable))) {
            *ppvObject = static_cast<IInspectable*>(static_cast<::IActivationFactory*>(this));
        } else if (IsEqualIID(riid, __uuidof(::IActivationFactory))) {
            *ppvObject = static_cast<::IActivationFactory*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeolocatorStatics))) {
            *ppvObject = static_cast<WDG::IGeolocatorStatics*>(this);
        } else if (IsEqualIID(riid, __uuidof(WDG::IGeolocatorStatics2))) {
            *ppvObject = static_cast<WDG::IGeolocatorStatics2*>(this);
        } else {
            *ppvObject = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE GetIids(ULONG* iidCount, IID** iids) override {
        return CopyIids({__uuidof(IInspectable),
                         __uuidof(::IActivationFactory),
                         __uuidof(WDG::IGeolocatorStatics),
                         __uuidof(WDG::IGeolocatorStatics2)}, iidCount, iids);
    }

    HRESULT STDMETHODCALLTYPE GetRuntimeClassName(HSTRING* className) override {
        return SetRuntimeClassName(kGeolocatorClass, className);
    }

    HRESULT STDMETHODCALLTYPE GetTrustLevel(TrustLevel* trustLevel) override {
        return ReturnTrustLevel(trustLevel);
    }

    HRESULT STDMETHODCALLTYPE ActivateInstance(IInspectable** instance) override {
        if (!instance) return E_POINTER;
        *instance = nullptr;
        FakeGeolocator* geolocator = new (std::nothrow) FakeGeolocator();
        if (!geolocator) return E_OUTOFMEMORY;
        *instance = static_cast<IInspectable*>(static_cast<WDG::IGeolocator*>(geolocator));
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE RequestAccessAsync(AccessOperation** result) override {
        if (!result) return E_POINTER;
        FakeAsyncAccessOp* operation = new (std::nothrow) FakeAsyncAccessOp();
        if (!operation) return E_OUTOFMEMORY;
        *result = static_cast<AccessOperation*>(operation);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetGeopositionHistoryAsync(WF::DateTime, __FIAsyncOperation_1___FIVectorView_1_Windows__CDevices__CGeolocation__CGeoposition** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE GetGeopositionHistoryWithDurationAsync(WF::DateTime, WF::TimeSpan, __FIAsyncOperation_1___FIVectorView_1_Windows__CDevices__CGeolocation__CGeoposition** result) override {
        if (!result) return E_POINTER;
        *result = nullptr;
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE get_IsDefaultGeopositionRecommended(boolean* value) override {
        if (!value) return E_POINTER;
        *value = 0;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE put_DefaultGeoposition(WF::IReference<WDG::BasicGeoposition>*) override {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE get_DefaultGeoposition(WF::IReference<WDG::BasicGeoposition>** value) override {
        if (!value) return E_POINTER;
        *value = nullptr;
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
};

bool IsGeolocatorClass(HSTRING classId) {
    if (!classId) return false;
    PCWSTR raw = WindowsGetStringRawBuffer(classId, nullptr);
    return raw && wcscmp(raw, kGeolocatorClass) == 0;
}

HRESULT WINAPI HookCoCreateInstance(REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, REFIID riid, LPVOID* ppv) {
    if (GetEnvaraPrivacyConfig().hasGeo && IsEqualCLSID(rclsid, kLocationClsid)) {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        return CreateObject<FakeLocation>(riid, ppv);
    }
    CoCreateInstanceFn original = reinterpret_cast<CoCreateInstanceFn>(g_coCreateInstance);
    return original ? original(rclsid, pUnkOuter, dwClsContext, riid, ppv) : E_FAIL;
}

HRESULT WINAPI HookCoCreateInstanceEx(REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, COSERVERINFO* pServerInfo, DWORD dwCount, MULTI_QI* pResults) {
    if (GetEnvaraPrivacyConfig().hasGeo && IsEqualCLSID(rclsid, kLocationClsid)) {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        if (!pResults || dwCount == 0) return E_INVALIDARG;
        bool anySuccess = false;
        HRESULT firstFailure = S_OK;
        for (DWORD index = 0; index < dwCount; ++index) {
            pResults[index].pItf = nullptr;
            if (!pResults[index].pIID) {
                pResults[index].hr = E_POINTER;
            } else {
                pResults[index].hr = CreateObject<FakeLocation>(*pResults[index].pIID, reinterpret_cast<void**>(&pResults[index].pItf));
            }
            if (SUCCEEDED(pResults[index].hr)) {
                anySuccess = true;
            } else if (SUCCEEDED(firstFailure)) {
                firstFailure = pResults[index].hr;
            }
        }
        return anySuccess ? S_OK : firstFailure;
    }
    CoCreateInstanceExFn original = reinterpret_cast<CoCreateInstanceExFn>(g_coCreateInstanceEx);
    return original ? original(rclsid, pUnkOuter, dwClsContext, pServerInfo, dwCount, pResults) : E_FAIL;
}

HRESULT WINAPI HookRoGetActivationFactory(HSTRING activatableClassId, REFIID iid, void** factory) {
    if (factory) *factory = nullptr;
    if (!factory) return E_POINTER;
    if (GetEnvaraPrivacyConfig().hasGeo && IsGeolocatorClass(activatableClassId)) {
        return CreateObject<FakeGeolocatorFactory>(iid, factory);
    }
    RoGetActivationFactoryFn original = reinterpret_cast<RoGetActivationFactoryFn>(g_roGetActivationFactory);
    return original ? original(activatableClassId, iid, factory) : E_FAIL;
}

HRESULT WINAPI HookRoActivateInstance(HSTRING activatableClassId, IInspectable** instance) {
    if (instance) *instance = nullptr;
    if (!instance) return E_POINTER;
    if (GetEnvaraPrivacyConfig().hasGeo && IsGeolocatorClass(activatableClassId)) {
        FakeGeolocator* geolocator = new (std::nothrow) FakeGeolocator();
        if (!geolocator) return E_OUTOFMEMORY;
        *instance = static_cast<IInspectable*>(static_cast<WDG::IGeolocator*>(geolocator));
        return S_OK;
    }
    RoActivateInstanceFn original = reinterpret_cast<RoActivateInstanceFn>(g_roActivateInstance);
    return original ? original(activatableClassId, instance) : E_FAIL;
}

}

void RegisterGeoComAndWinRtHooks() {
    RegisterApiHook("ole32.dll", "CoCreateInstance", reinterpret_cast<void*>(&HookCoCreateInstance), &g_coCreateInstance);
    RegisterApiHook("ole32.dll", "CoCreateInstanceEx", reinterpret_cast<void*>(&HookCoCreateInstanceEx), &g_coCreateInstanceEx);
    RegisterApiHook("combase.dll", "CoCreateInstance", reinterpret_cast<void*>(&HookCoCreateInstance), &g_coCreateInstance);
    RegisterApiHook("combase.dll", "CoCreateInstanceEx", reinterpret_cast<void*>(&HookCoCreateInstanceEx), &g_coCreateInstanceEx);
    RegisterApiHook("combase.dll", "RoGetActivationFactory", reinterpret_cast<void*>(&HookRoGetActivationFactory), &g_roGetActivationFactory);
    RegisterApiHook("combase.dll", "RoActivateInstance", reinterpret_cast<void*>(&HookRoActivateInstance), &g_roActivateInstance);
}
