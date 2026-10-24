// IPackageCatalog.aidl
package dev.ncc.su;

import android.content.pm.PackageInfo;
import rikka.parcelablelist.ParcelableListSlice;

interface IPackageCatalog {
    ParcelableListSlice<PackageInfo> getPackages(int flags);
}