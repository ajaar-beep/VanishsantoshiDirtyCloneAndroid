package com.example.dirtyclone;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** adb hooks: am broadcast -a com.example.dirtyclone.RUN (or .RESTORE) */
public final class RunReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String action = intent == null ? "" : intent.getAction();
        Intent i = new Intent(context, DirtyCloneActivity.class);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        i.putExtra("com.example.dirtyclone.RESTORE".equals(action) ? "restore" : "autorun", true);
        context.startActivity(i);
    }
}
