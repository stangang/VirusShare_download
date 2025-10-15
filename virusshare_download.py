# coding=utf-8
'''
    VirusShare样本下载脚本 - 从hash.txt读取哈希值
    限制每分钟最多下载4个文件，保证成功下载1000个文件
'''

import urllib.request
import urllib.parse
import http.cookiejar
import datetime
import time
import re
import os
import ssl
import json
import zipfile
import io
from collections import deque


class VirusShareAPIDownloader:
    def __init__(self, api_key, download_dir="malware_samples"):
        self.api_key = api_key
        self.download_dir = download_dir
        self.base_api_url = 'https://virusshare.com/apiv2/'
        self.downloaded_count = 0
        self.max_downloads = 1000  # 总共下载1000个文件
        self.request_count = 0
        self.last_request_time = 0

        # 速率限制配置
        self.downloads_per_minute = 4  # 每分钟最多4个下载
        self.download_times = deque()  # 记录下载时间戳

        # 创建下载目录
        if not os.path.exists(download_dir):
            os.makedirs(download_dir)

        # 设置SSL上下文
        self.setup_ssl()

    def setup_ssl(self):
        """设置SSL上下文"""
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        self.ssl_context = ssl_context

    def enforce_rate_limit(self):
        """强制执行速率限制，确保每分钟不超过4个下载"""
        current_time = time.time()

        # 移除超过1分钟的时间记录
        while self.download_times and current_time - self.download_times[0] > 60:
            self.download_times.popleft()

        # 如果当前分钟内的下载数已达到限制，等待
        if len(self.download_times) >= self.downloads_per_minute:
            oldest_time = self.download_times[0]
            wait_time = 60 - (current_time - oldest_time) + 1  # 加1秒确保安全
            if wait_time > 0:
                print(f"⚠️ 速率限制：本分钟已下载 {len(self.download_times)} 个文件，等待 {wait_time:.1f} 秒...")
                time.sleep(wait_time)
                # 更新当前时间
                current_time = time.time()
                # 重新清理时间记录
                while self.download_times and current_time - self.download_times[0] > 60:
                    self.download_times.popleft()

    def make_api_request(self, endpoint, params=None, is_download=False):
        """发送API请求，包含速率限制处理"""
        # 如果是下载请求，检查速率限制
        if is_download:
            self.enforce_rate_limit()

        # 基础速率限制：避免请求过快
        current_time = time.time()
        if current_time - self.last_request_time < 1.0:  # 至少1秒间隔
            time.sleep(1.0 - (current_time - self.last_request_time))

        try:
            # 构建请求URL
            url = f"{self.base_api_url}{endpoint}"
            if params:
                query_string = urllib.parse.urlencode(params)
                url = f"{url}?{query_string}"

            print(f"API请求: {url}")

            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': 'application/json'
            }

            # 创建请求
            request = urllib.request.Request(url, headers=headers)

            # 发送请求
            with urllib.request.urlopen(request, context=self.ssl_context, timeout=30) as response:
                self.request_count += 1
                self.last_request_time = time.time()

                # 如果是下载请求，记录时间戳
                if is_download:
                    self.download_times.append(time.time())
                    print(f"📊 本分钟下载计数: {len(self.download_times)}/{self.downloads_per_minute}")

                if endpoint == 'download':
                    # 下载请求返回的是文件内容
                    return response.read(), response.getcode()
                else:
                    # 其他请求返回JSON
                    content = response.read().decode('utf-8')
                    return json.loads(content), response.getcode()

        except urllib.error.HTTPError as e:
            self.last_request_time = time.time()

            if e.code == 204:
                print("⚠️ 请求速率限制，等待5秒...")
                time.sleep(5)
                return self.make_api_request(endpoint, params, is_download)
            elif e.code == 400:
                print("✗ 错误请求：参数错误")
            elif e.code == 403:
                print("✗ 无权限：请检查API密钥")
            elif e.code == 404:
                print("✗ 文件未找到")
            elif e.code == 500:
                print("✗ 服务器内部错误")
            elif e.code == 503:
                print("✗ 服务不可用，等待10秒...")
                time.sleep(10)
                return self.make_api_request(endpoint, params, is_download)

            return None, e.code
        except Exception as e:
            print(f"✗ API请求错误: {e}")
            return None, None

    def quick_check_hash(self, file_hash):
        """快速检查文件状态"""
        print(f"快速检查哈希: {file_hash}")

        params = {
            'apikey': self.api_key,
            'hash': file_hash
        }

        response, status_code = self.make_api_request('quick', params)

        if response and 'response' in response:
            status = response['response']
            if status == 0:
                print(f"  - 状态: 未知")
                return False
            elif status == 1:
                print(f"  - 状态: 恶意软件")
                return True
            elif status == 2:
                print(f"  - 状态: 良性文件")
                return False

        return False

    def download_sample(self, file_hash):
        """下载样本文件"""
        print(f"下载样本: {file_hash}")

        params = {
            'apikey': self.api_key,
            'hash': file_hash
        }

        file_data, status_code = self.make_api_request('download', params, is_download=True)

        if file_data and status_code == 200:
            # 文件以zip格式下载，密码为'infected'
            try:
                # 创建内存中的zip文件
                zip_buffer = io.BytesIO(file_data)

                with zipfile.ZipFile(zip_buffer, 'r') as zip_file:
                    # 尝试用密码'infected'解压
                    zip_file.setpassword(b'infected')

                    # 获取zip中的文件列表
                    file_list = zip_file.namelist()
                    if file_list:
                        # 提取第一个文件（通常只有一个文件）
                        sample_filename = file_list[0]
                        sample_data = zip_file.read(sample_filename)

                        # 保存样本文件
                        output_filename = f"{file_hash}_{sample_filename}"
                        output_path = os.path.join(self.download_dir, output_filename)

                        with open(output_path, 'wb') as f:
                            f.write(sample_data)

                        file_size = len(sample_data)
                        self.downloaded_count += 1
                        print(f"✓ 下载成功! {output_filename} ({file_size} bytes)")
                        print(f"  总进度: {self.downloaded_count}/{self.max_downloads}")
                        return True
                    else:
                        print("✗ ZIP文件中没有文件")

            except zipfile.BadZipFile:
                print("✗ 无效的ZIP文件")
            except RuntimeError as e:
                if 'Bad password' in str(e):
                    print("✗ ZIP密码错误")
                else:
                    print(f"✗ ZIP解压错误: {e}")
            except Exception as e:
                print(f"✗ 处理下载文件时错误: {e}")

        return False

    def read_all_hashes_from_file(self, hash_file_path="hash.txt"):
        """从hash.txt文件中读取所有哈希值"""
        hashes = []
        try:
            print(f"从文件 {hash_file_path} 读取哈希值...")
            with open(hash_file_path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # 支持多种哈希格式
                        if re.match(r'^[a-fA-F0-9]{32}$', line):  # MD5
                            hashes.append(line)
                        elif re.match(r'^[a-fA-F0-9]{40}$', line):  # SHA1
                            hashes.append(line)
                        elif re.match(r'^[a-fA-F0-9]{64}$', line):  # SHA256
                            hashes.append(line)
                        elif re.match(r'^[a-fA-F0-9]{56}$', line):  # SHA224
                            hashes.append(line)
                        elif re.match(r'^[a-fA-F0-9]{96}$', line):  # SHA384
                            hashes.append(line)
                        elif re.match(r'^[a-fA-F0-9]{128}$', line):  # SHA512
                            hashes.append(line)
                        else:
                            print(f"警告: 第{line_num}行不是有效的哈希格式: {line}")

            print(f"从文件读取 {len(hashes)} 个有效哈希值")
            return hashes

        except FileNotFoundError:
            print(f"✗ 错误: 文件 {hash_file_path} 不存在")
            return []
        except Exception as e:
            print(f"✗ 读取哈希文件错误: {e}")
            return []

    def calculate_wait_time(self):
        """计算需要等待的时间"""
        if not self.download_times:
            return 0

        current_time = time.time()
        # 移除超过1分钟的时间记录
        while self.download_times and current_time - self.download_times[0] > 60:
            self.download_times.popleft()

        if len(self.download_times) < self.downloads_per_minute:
            return 0

        # 计算需要等待到最老的时间记录满1分钟
        oldest_time = self.download_times[0]
        wait_time = 60 - (current_time - oldest_time) + 1  # 加1秒确保安全
        return max(0, wait_time)

    def estimate_total_time(self, success_rate=0.5):
        """估算总下载时间"""
        # 假设50%的成功率，需要处理的哈希数量
        estimated_hashes = self.max_downloads / success_rate
        total_minutes = estimated_hashes / self.downloads_per_minute
        hours = int(total_minutes // 60)
        minutes = int(total_minutes % 60)
        return hours, minutes, int(estimated_hashes)

    def run_download(self):
        """运行下载任务 - 持续处理直到下载1000个文件"""
        print("=" * 60)
        print("VirusShare API 样本下载器")
        print(f"速率限制: 每分钟最多 {self.downloads_per_minute} 个下载")
        print(f"目标数量: {self.max_downloads} 个文件")
        print("=" * 60)

        # 从hash.txt读取所有哈希值
        all_hashes = self.read_all_hashes_from_file("hash.txt")

        if not all_hashes:
            print("错误：没有可用的哈希列表")
            return

        # 估算总时间
        hours, minutes, estimated_hashes = self.estimate_total_time()
        print(f"哈希文件包含 {len(all_hashes)} 个哈希值")
        print(f"预计需要处理约 {estimated_hashes} 个哈希值")
        print(f"预计总时间: {hours}小时{minutes}分钟")
        print("=" * 60)

        success_count = 0
        skipped_count = 0
        error_count = 0
        processed_count = 0
        start_time = time.time()

        # 持续处理哈希值，直到下载够1000个文件
        while self.downloaded_count < self.max_downloads and processed_count < len(all_hashes):
            file_hash = all_hashes[processed_count]
            processed_count += 1

            print(f"\n[{processed_count}/{len(all_hashes)}] 处理哈希: {file_hash}")

            # 检查当前分钟内的下载计数
            current_count = len(self.download_times)
            if current_count >= self.downloads_per_minute:
                wait_time = self.calculate_wait_time()
                if wait_time > 0:
                    print(f"⏰ 达到速率限制，等待 {wait_time:.1f} 秒...")
                    time.sleep(wait_time)

            # 快速检查文件状态
            if not self.quick_check_hash(file_hash):
                print("  - 跳过：文件不是恶意软件或未找到")
                skipped_count += 1
                continue

            # 下载样本
            if self.download_sample(file_hash):
                success_count += 1
            else:
                error_count += 1

            # 在请求之间添加基础延迟
            time.sleep(1)

            # 每10个文件显示一次详细统计
            if processed_count % 10 == 0:
                elapsed_time = time.time() - start_time
                files_per_minute = success_count / (elapsed_time / 60) if elapsed_time > 0 else 0
                success_rate = (success_count / processed_count) * 100 if processed_count > 0 else 0
                print(f"\n📈 当前统计:")
                print(f"   成功: {success_count}, 跳过: {skipped_count}, 错误: {error_count}")
                print(f"   已处理: {processed_count}/{len(all_hashes)}")
                print(f"   成功率: {success_rate:.1f}%")
                print(f"   平均速度: {files_per_minute:.2f} 文件/分钟")
                print(f"   已运行时间: {elapsed_time / 60:.1f} 分钟")

        # 检查是否因为哈希值不足而停止
        if self.downloaded_count < self.max_downloads and processed_count >= len(all_hashes):
            print(f"\n⚠️ 警告: 哈希文件中的所有 {len(all_hashes)} 个哈希值已处理完毕")
            print(f"但只成功下载了 {self.downloaded_count} 个文件，未达到目标 {self.max_downloads}")
            print("请提供更多哈希值或检查哈希文件的质量")

        total_time = time.time() - start_time
        hours = int(total_time // 3600)
        minutes = int((total_time % 3600) // 60)
        success_rate = (success_count / processed_count) * 100 if processed_count > 0 else 0

        print("\n" + "=" * 60)
        print("下载任务完成!")
        print(f"成功下载: {success_count} 个文件")
        print(f"跳过文件: {skipped_count} 个")
        print(f"错误文件: {error_count} 个")
        print(f"总处理哈希: {processed_count} 个")
        print(f"成功率: {success_rate:.1f}%")
        print(f"总API请求: {self.request_count}")
        print(f"总运行时间: {hours}小时{minutes}分钟")
        print("=" * 60)


def main():
    """主函数"""
    # 配置参数
    API_KEY = "HloscHpGRqkLm6bXuLIoIl33Dh93GXVQ"  # 替换为你的API密钥
    DOWNLOAD_DIR = "malware_samples"

    # 创建下载器实例
    downloader = VirusShareAPIDownloader(
        api_key=API_KEY,
        download_dir=DOWNLOAD_DIR
    )

    # 运行下载任务
    downloader.run_download()

    print("\n重要提醒:")
    print("1. 所有下载的文件都是真实的恶意软件!")
    print("2. 请在隔离环境中处理这些文件!")
    print("3. ZIP文件密码: 'infected'")
    print("4. 遵守所有相关法律法规!")


if __name__ == "__main__":
    main()

