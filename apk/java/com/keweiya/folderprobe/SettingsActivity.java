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
    private int widthMode = 2;
    private TextView colsLabel;
    private TextView rowsLabel;
    private TextView modeLabel;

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
        root.addView(seek(2, 4, columns, v -> { columns = v + 3; refresh(); }));

        rowsLabel = new TextView(this);
        rowsLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        root.addView(rowsLabel);
        root.addView(seek(2, 6, rows, v -> { rows = v + 3; refresh(); }));

        modeLabel = new TextView(this);
        modeLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        root.addView(modeLabel);
        root.addView(seek(0, 4, widthMode, v -> { widthMode = v; refresh(); }));

        Button save = new Button(this);
        save.setText("保存并应用");
        save.setOnClickListener(v -> { save(); Toast.makeText(this, "已保存", Toast.LENGTH_SHORT).show(); });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(24);
        root.addView(save, lp);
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
        modeLabel.setText("宽度模式: " + widthMode + "（2=推荐 81dp 格子）");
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
                else if ("rows".equals(kv[0])) rows = Math.max(3, Math.min(8, v));
                else if ("widthmode".equals(kv[0])) widthMode = Math.max(0, Math.min(4, v));
            }
        } catch (Throwable ignored) { }
    }

    private void save() {
        try (FileOutputStream out = new FileOutputStream(configFile())) {
            String text = "columns=" + columns + "\nrows=" + rows + "\nwidthmode=" + widthMode + "\n";
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            Toast.makeText(this, "保存失败: " + t, Toast.LENGTH_LONG).show();
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }
}
