#include <jni.h>
#include <string>

extern std::string execute_hcw_command(const std::string& command, const std::string& data_dir);

extern "C" JNIEXPORT jstring JNICALL
Java_com_hcw_wallet_MainActivity_runHcwEngine(
        JNIEnv* env,
        jobject,
        jstring j_command,
        jstring j_data_dir) {

    const char* cmd_cstr = env->GetStringUTFChars(j_command, nullptr);
    const char* dir_cstr = env->GetStringUTFChars(j_data_dir, nullptr);

    std::string command(cmd_cstr);
    std::string data_dir(dir_cstr);

    env->ReleaseStringUTFChars(j_command, cmd_cstr);
    env->ReleaseStringUTFChars(j_data_dir, dir_cstr);

    std::string result = execute_hcw_command(command, data_dir);
    return env->NewStringUTFUTF(result.c_str());
}
