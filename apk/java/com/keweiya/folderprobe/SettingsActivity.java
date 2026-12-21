package com.keweiya.folderprobe;

import android.app.Activity;
import android.os.Bundle;
import android.os.Environment;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.SeekBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/** Simple settings UI: writes columns/rows/widthmode to the config file the module reads. */
public final class SettingsActivity extends Activity {
    private int columns = 4;
    private int rows = 6;
    private int hpad = 0;
    private int rowgap = 0;  // signed delta in dp; slider shown as rowgap + 50
    private TextView colsLabel;
    private TextView rowsLabel;
    private TextView hpadLabel;
    private TextView rowgapLabel;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        load();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(24);
        root.setPadding(pad, pad, pad, pad);
        root.setGravity(Gravity.CENTER_HORIZONTAL);

        TextView title = new TextView(this);
        title.setText("FolderProbe 文件夹设置");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        root.addView(title);

        colsLabel = new TextView(this);
        colsLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        root.addView(colsLabel);
        root.addView(seek(0, 3, columns - 3, v -> { columns = v + 3; refresh(); }));

        rowsLabel = new TextView(this);
        rowsLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        root.addView(rowsLabel);
        root.addView(seek(0, 3, rows - 3, v -> { rows = v + 3; refresh(); }));

        hpadLabel = new TextView(this);
        hpadLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        root.addView(hpadLabel);
        root.addView(seek(0, 50, hpad, v -> { hpad = v; refresh(); }));

        rowgapLabel = new TextView(this);
        rowgapLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        root.addView(rowgapLabel);
        root.addView(seek(0, 100, rowgap + 50, v -> { rowgap = v - 50; refresh(); }));

        Button save = new Button(this);
        save.setText("保存并应用");
        save.setOnClickListener(v -> { save(0); Toast.makeText(this, "已保存", Toast.LENGTH_SHORT).show(); });
        Button restart = new Button(this);
        restart.setText("保存并重启桌面");
        restart.setOnClickListener(v -> {
            save(System.currentTimeMillis());
            Toast.makeText(this, "已保存，正在重启桌面…", Toast.LENGTH_SHORT).show();
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(24);
        root.addView(save, lp);
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp2.topMargin = dp(12);
        root.addView(restart, lp2);
        refresh();
        setContentView(root);
    }

    private interface OnChange { void run(int v); }

    private SeekBar seek(int min, int max, int value, OnChange cb) {
        SeekBar bar = new SeekBar(this);
        bar.setMax(max - min);
        bar.setProgress(Math.max(0, Math.min(max - min, value - min)));
        bar.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar s, int p, boolean fromUser) { cb.run(p + min); }
            @Override public void onStartTrackingTouch(SeekBar s) {}
            @Override public void onStopTrackingTouch(SeekBar s) {}
        });
        return bar;
    }

    private void refresh() {
        colsLabel.setText("文件夹列数: " + columns);
        rowsLabel.setText("文件夹行数: " + rows);
        hpadLabel.setText("水平边距: " + (hpad == 0 ? "关闭" : hpad + " dp"));
        rowgapLabel.setText("行间距: " + (rowgap == 0 ? "默认" : (rowgap > 0 ? "+" : "") + rowgap + " dp"));
    }

    private File configFile() {
        File dir = getExternalMediaDirs()[0];
        if (dir == null) dir = new File(Environment.getExternalStorageDirectory(), "Android/media/" + getPackageName());
        if (!dir.exists()) dir.mkdirs();
        return new File(dir, "config.txt");
    }

    private void load() {
        try {
            File f = configFile();
            if (!f.exists()) return;
            byte[] raw = java.nio.file.Files.readAllBytes(f.toPath());
            for (String line : new String(raw, StandardCharsets.UTF_8).split("\n")) {
                String[] kv = line.trim().split("=", 2);
                if (kv.length != 2) continue;
                int v = Integer.parseInt(kv[1].trim());
                if ("columns".equals(kv[0])) columns = Math.max(3, Math.min(6, v));
                else if ("rows".equals(kv[0])) rows = Math.max(3, Math.min(6, v));
                else if ("hpad".equals(kv[0])) hpad = Math.max(0, Math.min(50, v));
                else if ("rowgap".equals(kv[0])) rowgap = Math.max(-60, Math.min(60, v));
            }
        } catch (Throwable ignored) { }
    }

    private void save(long restartNonce) {
        try (FileOutputStream out = new FileOutputStream(configFile())) {
            String text = "columns=" + columns + "\nrows=" + rows
                    + "\nhpad=" + hpad + "\nrowgap=" + rowgap + "\nwidthmode=2\n"
                    + (restartNonce > 0 ? "restart=" + restartNonce + "\n" : "");
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            Toast.makeText(this, "保存失败: " + t, Toast.LENGTH_LONG).show();
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }
}
