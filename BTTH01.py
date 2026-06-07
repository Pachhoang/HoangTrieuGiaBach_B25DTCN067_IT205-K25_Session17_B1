raw_logs = []
processed_logs = []


def clean_logs(log_text):
    """
    Làm sạch dữ liệu log:
    - Xóa ký tự đặc biệt !@#$
    - Tách log bằng dấu ;
    """

    remove_table = str.maketrans("", "", "!@#$")

    cleaned_text = log_text.translate(remove_table)

    log_list = cleaned_text.split(";")

    log_list = [log.strip() for log in log_list if log.strip() != ""]

    return log_list


def filter_danger_logs():
    """
    Lọc các log nguy hiểm chứa ERROR hoặc CRITICAL
    """

    global processed_logs

    processed_logs = [
        log
        for log in raw_logs
        if "error" in log.lower() or "critical" in log.lower()
    ]

    return processed_logs


def mask_ip(log_list):
    """
    Mã hóa địa chỉ IP
    """

    masked_logs = []

    for log in log_list:

        words = log.split()

        new_words = []

        for word in words:

            if "." in word:

                ip_parts = word.split(".")

                if len(ip_parts) == 4:

                    masked_ip = ".".join(ip_parts[:2]) + ".*.*"

                    new_words.append(masked_ip)

                else:
                    new_words.append(word)

            else:
                new_words.append(word)

        new_log = " ".join(new_words)

        masked_logs.append(new_log)

    return masked_logs


def show_menu():
    """
    Hiển thị menu
    """

    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    print("=================================================")


def main():
    """
    Hàm chạy chương trình
    """

    global raw_logs

    while True:

        show_menu()

        choice = input("Chọn chức năng (1-4): ")

        if choice == "1":

            print("\n--- NẠP DỮ LIỆU LOG ---")

            log_input = input(
                "Nhập chuỗi log thô (cách nhau bởi dấu ;): "
            )

            raw_logs = clean_logs(log_input)

            print(
                f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống."
            )

        elif choice == "2":

            print("\n--- LỌC CẢNH BÁO ---")

            if len(raw_logs) == 0:

                print(
                    "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )

            else:

                danger_logs = filter_danger_logs()

                print(
                    f"Tìm thấy {len(danger_logs)} cảnh báo nguy hiểm:"
                )

                for log in danger_logs:
                    print("-", log)

        elif choice == "3":

            print("\n--- MÃ HÓA IP ---")

            if len(raw_logs) == 0:

                print(
                    "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )

            else:

                safe_logs = mask_ip(processed_logs)

                print("Báo cáo log an toàn:")

                for index, log in enumerate(safe_logs, start=1):
                    print(f"{index}. {log}")

        elif choice == "4":

            print("Đóng hệ thống thành công.")

            break

        else:

            print("Lựa chọn không hợp lệ.")


main()