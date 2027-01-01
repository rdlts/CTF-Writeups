# hackvohantienBIDV

### Date: 13/12/2026

---

**Challenge**: can you help me reverse this apk file ?

**Author**: vtnam

---

Một file tar `hackvohantienbidv.tar`, khi `tar -xf` ta được `hackvohantienBIDV.apk`, giờ ta thử `jadx-gui` để đọc source code của nó.

Trong mấy bài có apk, mình thấy có 2 file này là quan trọng nhất.

![oh yea](./important-shit.png)

Xem thử file `AndroidManifest.xml`.

```java
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    android:versionCode="1"
    android:versionName="1.0"
    package="com.ctf.easyapk">
    <uses-sdk
        android:minSdkVersion="24"
        android:targetSdkVersion="34"/>
    <application
        android:label="@string/app_name"
        android:allowBackup="false">
        <activity
            android:name="com.ctf.easyapk.MainActivity" <------------------ // Here!!!
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>
```

Đi theo `MainActivity`.

```java
package com.ctf.easyapk;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/* JADX INFO: loaded from: classes.dex */
public class MainActivity extends Activity implements View.OnClickListener {
    private EditText input;
    private TextView result;

    @Override // android.view.View.OnClickListener
    public void onClick(View view) {
        boolean zCheck = Checker.check(this, this.input.getText().toString().trim()); <------------------ // Here again!!!!
        TextView textView = this.result;
        if (zCheck) {
            textView.setText("Correct! Submit it :)");
            textView.setTextColor(-16742400);
        } else {
            textView.setText("Wrong flag, try again!");
            textView.setTextColor(-65536);
        }
    }

    @Override // android.app.Activity
    protected void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        LinearLayout linearLayout = new LinearLayout(this);
        linearLayout.setOrientation(1);
        linearLayout.setPadding(64, 128, 64, 64);
        TextView textView = new TextView(this);
        textView.setText("Flag Checker");
        textView.setTextSize(28.0f);
        linearLayout.addView(textView);
        EditText editText = new EditText(this);
        editText.setHint("W1{...}");
        editText.setSingleLine(true);
        this.input = editText;
        linearLayout.addView(editText);
        Button button = new Button(this);
        button.setText("Check");
        button.setOnClickListener(this);
        linearLayout.addView(button);
        TextView textView2 = new TextView(this);
        textView2.setTextSize(18.0f);
        this.result = textView2;
        linearLayout.addView(textView2);
        setContentView(linearLayout);
    }
}
```

Mấy cái trong `onCreate` là trong trường hợp chúng ta tải apk về mở trên điện thoại, không quan trọng, skip vào thẳng cái phần `Checker.check`.

```java
package com.ctf.easyapk;

import android.content.Context;
import android.util.Base64;

/* JADX INFO: loaded from: classes.dex */
public class Checker {
    private static final int[] ENC = {87, 8, 48, 88, 10, 2, 67, 1};
    private static final String KEY = "droid";

    public static boolean check(Context context, String str) {
        int length;
        if (!str.startsWith("W1{") || !str.endsWith("}") || (length = str.length()) != 21) {
            return false;
        }
        String strSubstring = str.substring(3, length - 1);
        return checkPart1(strSubstring.substring(0, 8)) && checkPart2(context, strSubstring.substring(8));
    }

    private static boolean checkPart1(String str) {
        for (int i = 0; i < str.length(); i++) {
            char cCharAt = str.charAt(i);
            String str2 = KEY;
            if ((cCharAt ^ str2.charAt(i % str2.length())) != ENC[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean checkPart2(Context context, String str) {
        return Base64.encodeToString(new StringBuilder(str).reverse().toString().getBytes(), 2).equals(context.getString(R.string.secret));
    }
```

Vậy trong `check` flag `W1{...}` sẽ được chia ra 2 phần: 0 -> 7 và 7 -> còn lại.

Phần 0 -> 7 chỉ đơn giản là `userInput[index] ^ KEY[index % KEY.length()] == ENC[index]`.

`a ^ b == c` => `c ^ b == a` nên ta chỉ đơn giản lấy `ENC[index] ^ KEY[index % KEY.length()]` là ra flag từ index 0 -> 7.

```py
ENC = [87, 8, 48, 88, 10, 2, 67, 1]
KEY = "droid"

for i in range(0, 8):
    print(chr(ENC[i] ^ ord(KEY[i % len(KEY)])), end='')
```

Ta có được `W1{3z_1nf1n...}`.

Phần thứ 2 thì ta thấy nó Base64-ed `userInput.reverse()` và so sánh với một string `secret`. Như mình đã nhắc đến ở trên tất cả strings có thể được tìm thấy trong file `strings.xml`.

```java
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">Flag Checker</string>
    <string name="secret">eTNuMG1fM3Qx</string>
    <string name="flag">W1{th1s_1s_n0t_th3_fl4g_l0l}</string>
</resources>
```

Nhìn thấy cái flag kia là bịp bợm rồi (dù lúc thi mình có thử submit... (bởi vì mấy anh nói là không bao giờ để fake flag vào (lied))).

Welp, có cái string `secret` rồi thì ta lên CyberChef thôi.

![yippee](./second-part.png)

Ta có được `W1{3z_1nf1n1t3_m0n3y}`

And that's the flag!

### Trivia

Bài này mình khá bất ngờ khi trong event lúc đó chỉ có khoảng 4-5 solves bởi vì nó khá dễ.